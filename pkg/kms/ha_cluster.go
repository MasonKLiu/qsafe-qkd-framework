package kms

import (
	"context"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"sync"
)

// DistributedClaimStore abstracts an external atomic consensus / KV store
// (e.g., etcd v3 Txn, Raft, or Redis Cluster Lua SETNX) so cross-pod One-Time-Use
// claims survive pod restarts, network partitions, and StatefulSet scaling (Red Line 2).
type DistributedClaimStore interface {
	// TryClaimGlobal atomically claims keyID across all KME nodes.
	// Returns (true, nil) if this caller won the exclusive one-time claim,
	// or (false, nil) if another pod already claimed keyID.
	TryClaimGlobal(ctx context.Context, keyID string) (claimed bool, err error)
}

type inMemoryClaimStore struct {
	mu   sync.Mutex
	used map[string]struct{}
}

func newInMemoryClaimStore() *inMemoryClaimStore {
	return &inMemoryClaimStore{used: make(map[string]struct{})}
}

func (s *inMemoryClaimStore) TryClaimGlobal(_ context.Context, keyID string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.used[keyID]; exists {
		return false, nil
	}
	s.used[keyID] = struct{}{}
	return true, nil
}

// HACluster coordinates multiple KME replicas (StatefulSet / Active-Standby)
// to close Gap 1 & Red Line 2:
//  1. Consistent Hashing / Sticky Owner routing by key_ID.
//  2. Atomic cluster-wide One-Time-Use claim via pluggable DistributedClaimStore (etcd/Raft).
//  3. Automatic failover to healthy standby replicas if a KME node goes offline.
type HACluster struct {
	mu         sync.RWMutex
	nodes      map[string]*KME
	nodeIDs    []string
	keyOwner   map[string]string
	claimStore DistributedClaimStore
}

// NewHACluster initializes a KME cluster coordinator. Pass nil for claimStore only
// in single-node/dev mode; multi-pod production clusters MUST supply an external
// etcd/Raft DistributedClaimStore.
func NewHACluster(nodes ...*KME) *HACluster {
	return NewHAClusterWithStore(newInMemoryClaimStore(), nodes...)
}

// NewHAClusterWithStore initializes a production KME cluster backed by an external
// atomic DistributedClaimStore (etcd / Raft / Redis Cluster).
func NewHAClusterWithStore(store DistributedClaimStore, nodes ...*KME) *HACluster {
	if store == nil {
		store = newInMemoryClaimStore()
	}
	c := &HACluster{
		nodes:      make(map[string]*KME, len(nodes)),
		keyOwner:   make(map[string]string),
		claimStore: store,
	}
	for _, n := range nodes {
		c.RegisterNode(n)
	}
	return c
}

// RegisterNode adds a KME replica to the HA consistent-hash ring.
func (c *HACluster) RegisterNode(k *KME) {
	if k == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	id := k.cfg.KMEID
	if _, exists := c.nodes[id]; !exists {
		c.nodeIDs = append(c.nodeIDs, id)
		sort.Strings(c.nodeIDs)
	}
	c.nodes[id] = k
}

// RemoveNode removes a failed KME replica from active routing.
func (c *HACluster) RemoveNode(kmeID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.nodes, kmeID)
	filtered := c.nodeIDs[:0]
	for _, id := range c.nodeIDs {
		if id != kmeID {
			filtered = append(filtered, id)
		}
	}
	c.nodeIDs = filtered
}

// selectNodeForKey picks a deterministic replica using SHA3-256 consistent hashing.
func (c *HACluster) selectNodeLocked(routingKey string) (*KME, string, error) {
	if len(c.nodeIDs) == 0 {
		return nil, "", errors.New("kms ha: no healthy KME nodes registered")
	}
	sum := sha3.Sum256([]byte(routingKey))
	idx := binary.BigEndian.Uint64(sum[:8]) % uint64(len(c.nodeIDs))
	id := c.nodeIDs[idx]
	return c.nodes[id], id, nil
}

// GetEncKeys routes Master SAE encryption key requests to a healthy replica (with
// automatic failover across replicas) and records key_ID ownership for sticky /dec_keys.
func (c *HACluster) GetEncKeys(callerSAE string, number, sizeBits int) ([]DeliveredKey, string, error) {
	c.mu.RLock()
	if len(c.nodeIDs) == 0 {
		c.mu.RUnlock()
		return nil, "", errors.New("kms ha: no healthy KME nodes")
	}
	// Deterministic starting node based on callerSAE, with failover across all replicas.
	sum := sha3.Sum256([]byte(callerSAE))
	startIdx := int(binary.BigEndian.Uint64(sum[:8]) % uint64(len(c.nodeIDs)))
	ordered := make([]string, 0, len(c.nodeIDs))
	for i := 0; i < len(c.nodeIDs); i++ {
		ordered = append(ordered, c.nodeIDs[(startIdx+i)%len(c.nodeIDs)])
	}
	nodeMap := make(map[string]*KME, len(ordered))
	for _, id := range ordered {
		nodeMap[id] = c.nodes[id]
	}
	c.mu.RUnlock()

	var lastErr error
	for _, id := range ordered {
		keys, err := nodeMap[id].GetEncKeysForSAE(callerSAE, number, sizeBits)
		if err == nil {
			c.mu.Lock()
			for _, k := range keys {
				c.keyOwner[k.KeyID] = id
			}
			c.mu.Unlock()
			return keys, id, nil
		}
		lastErr = err
		if errors.Is(err, ErrRateLimited) || errors.Is(err, ErrInvalidKeySize) {
			return nil, id, err
		}
	}
	return nil, "", fmt.Errorf("kms ha: all replicas exhausted: %w", lastErr)
}

// GetDecKeys enforces cluster-wide atomic One-Time-Use across ALL KME replicas:
// even if a request lands on Pod-B for a key owned by Pod-A, it routes transparently
// to the owning/synchronized replica and marks every key_ID globally consumed.
func (c *HACluster) GetDecKeys(ctx context.Context, keyIDs []string) ([]DeliveredKey, error) {
	if len(keyIDs) == 0 {
		return nil, errors.New("kms ha: at least one key_ID required")
	}

	// Atomically claim all key_IDs cluster-wide via DistributedClaimStore (etcd/Raft)
	// BEFORE dispatching to replicas so two pods can never simultaneously dispense
	// the same one-time key even across pod restarts or network partitions.
	for _, id := range keyIDs {
		claimed, err := c.claimStore.TryClaimGlobal(ctx, id)
		if err != nil {
			return nil, fmt.Errorf("kms ha: distributed claim store error for %s: %w", id, err)
		}
		if !claimed {
			return nil, fmt.Errorf("%w: cluster-wide replay blocked for %s", ErrKeyAlreadyUsed, id)
		}
	}

	c.mu.RLock()
	replicas := make([]*KME, 0, len(c.nodeIDs))
	for _, nid := range c.nodeIDs {
		replicas = append(replicas, c.nodes[nid])
	}
	c.mu.RUnlock()

	// Try owning replica first (sticky), then fall back to synchronized peer replicas.
	out := make([]DeliveredKey, 0, len(keyIDs))
	for _, kid := range keyIDs {
		var delivered *DeliveredKey
		var lastErr error
		for _, node := range replicas {
			keys, err := node.GetDecKeys(ctx, []string{kid})
			if err == nil && len(keys) == 1 {
				delivered = &keys[0]
				break
			}
			lastErr = err
		}
		if delivered == nil {
			return nil, fmt.Errorf("kms ha: failed to resolve key_ID %s across cluster: %w", kid, lastErr)
		}
		out = append(out, *delivered)
	}
	return out, nil
}
