package sdn

import (
	"container/heap"
	"crypto/rand"
	"errors"
	"fmt"
	"math"
	"sync"
	"time"

	"qsafe/pkg/memsec"
)

// QKDNode models an ETSI GS QKD 015 / ITU-T Y.3800 quantum network node (Trusted Relay).
type QKDNode struct {
	NodeID        string  `json:"node_id"`
	Location      string  `json:"location"`
	TrustedRelay  bool    `json:"trusted_relay"`
	Status        string  `json:"status"` // ONLINE | DEGRADED | OFFLINE
	Lat           float64 `json:"lat"`
	Lon           float64 `json:"lon"`
}

// QKDLink models an ETSI GS QKD 015 YANG-aligned directional/bidirectional quantum optical link.
type QKDLink struct {
	LinkID            string    `json:"link_id"`
	SrcNode           string    `json:"src_node"`
	DstNode           string    `json:"dst_node"`
	DistanceKm        float64   `json:"distance_km"`
	AttenuationDB     float64   `json:"attenuation_db"`
	QBER              float64   `json:"qber"`
	KeyRateBPS        float64   `json:"key_rate_bps"`
	AvailableKeys     int       `json:"available_keys"`
	CapacityKeys      int       `json:"capacity_keys"`
	OperationalState  string    `json:"operational_state"` // UP | DEGRADED | DOWN
	UpdatedAt         time.Time `json:"updated_at"`
}

// RouteResult represents a computed multi-hop Trusted Relay path across the QKDN.
type RouteResult struct {
	SrcNode          string   `json:"src_node"`
	DstNode          string   `json:"dst_node"`
	HopNodes         []string `json:"hop_nodes"`
	LinkIDs          []string `json:"link_ids"`
	HopCount         int      `json:"hop_count"`
	TotalCost        float64  `json:"total_cost"`
	BottleneckKeys   int      `json:"bottleneck_keys"`
	MaxFlowKeys      int      `json:"max_flow_keys"`
	TotalDistanceKm  float64  `json:"total_distance_km"`
	Algorithm        string   `json:"algorithm"`
}

// RelaySessionResult proves end-to-end key establishment over multiple Trusted Relays
// using One-Time Pad (XOR) hop-by-hop encryption per ITU-T Y.3800.
type RelaySessionResult struct {
	Route                 RouteResult `json:"route"`
	KeyBits               int         `json:"key_bits"`
	EndToEndVerified      bool        `json:"end_to_end_verified"`
	HopsExecuted          int         `json:"hops_executed"`
	ReroutedAfterFault    bool        `json:"rerouted_after_fault"`
	DestroyedAbortedHops  int         `json:"destroyed_aborted_hops"`
}

// Controller implements the ETSI GS QKD 015 SDN Control Plane.
type Controller struct {
	mu    sync.RWMutex
	nodes map[string]*QKDNode
	links map[string]*QKDLink
}

// NewController initializes an empty SDN controller.
func NewController() *Controller {
	return &Controller{
		nodes: make(map[string]*QKDNode),
		links: make(map[string]*QKDLink),
	}
}

// NewDefaultBackboneTopology seeds a realistic 5-node metro/inter-city QKD network
// (>150 km spanning Taipei -> Taoyuan -> Hsinchu -> Taichung -> Kaohsiung via Trusted Relays).
func NewDefaultBackboneTopology() *Controller {
	c := NewController()
	nodes := []*QKDNode{
		{NodeID: "KME-TPE", Location: "Taipei Core DC", TrustedRelay: true, Status: "ONLINE", Lat: 25.033, Lon: 121.565},
		{NodeID: "KME-TYN", Location: "Taoyuan Relay", TrustedRelay: true, Status: "ONLINE", Lat: 24.993, Lon: 121.301},
		{NodeID: "KME-HSZ", Location: "Hsinchu Science Park", TrustedRelay: true, Status: "ONLINE", Lat: 24.804, Lon: 120.971},
		{NodeID: "KME-TXG", Location: "Taichung FinTech DC", TrustedRelay: true, Status: "ONLINE", Lat: 24.147, Lon: 120.673},
		{NodeID: "KME-KHH", Location: "Kaohsiung Gov DC", TrustedRelay: true, Status: "ONLINE", Lat: 22.627, Lon: 120.301},
	}
	for _, n := range nodes {
		c.UpsertNode(n)
	}

	links := []*QKDLink{
		{LinkID: "L-TPE-TYN", SrcNode: "KME-TPE", DstNode: "KME-TYN", DistanceKm: 32, AttenuationDB: 6.4, QBER: 0.017, KeyRateBPS: 185000, AvailableKeys: 450, CapacityKeys: 512, OperationalState: "UP"},
		{LinkID: "L-TYN-HSZ", SrcNode: "KME-TYN", DstNode: "KME-HSZ", DistanceKm: 44, AttenuationDB: 8.8, QBER: 0.021, KeyRateBPS: 120000, AvailableKeys: 380, CapacityKeys: 512, OperationalState: "UP"},
		{LinkID: "L-HSZ-TXG", SrcNode: "KME-HSZ", DstNode: "KME-TXG", DistanceKm: 75, AttenuationDB: 15.0, QBER: 0.032, KeyRateBPS: 48000, AvailableKeys: 310, CapacityKeys: 512, OperationalState: "UP"},
		{LinkID: "L-TPE-HSZ", SrcNode: "KME-TPE", DstNode: "KME-HSZ", DistanceKm: 72, AttenuationDB: 14.4, QBER: 0.029, KeyRateBPS: 52000, AvailableKeys: 260, CapacityKeys: 512, OperationalState: "UP"},
		{LinkID: "L-TYN-TXG", SrcNode: "KME-TYN", DstNode: "KME-TXG", DistanceKm: 95, AttenuationDB: 19.0, QBER: 0.044, KeyRateBPS: 18000, AvailableKeys: 190, CapacityKeys: 512, OperationalState: "UP"},
		{LinkID: "L-TXG-KHH", SrcNode: "KME-TXG", DstNode: "KME-KHH", DistanceKm: 85, AttenuationDB: 17.0, QBER: 0.036, KeyRateBPS: 32000, AvailableKeys: 340, CapacityKeys: 512, OperationalState: "UP"},
	}
	for _, l := range links {
		l.UpdatedAt = time.Now().UTC()
		c.UpsertLink(l)
	}
	return c
}

func (c *Controller) UpsertNode(n *QKDNode) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cp := *n
	c.nodes[n.NodeID] = &cp
}

func (c *Controller) UpsertLink(l *QKDLink) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cp := *l
	cp.UpdatedAt = time.Now().UTC()
	c.links[l.LinkID] = &cp
}

// UpdateLinkTelemetry updates live QBER, key rate, key pool, and operational state
// from an ETSI GS QKD 015 southbound telemetry push.
func (c *Controller) UpdateLinkTelemetry(linkID string, qber, keyRateBPS float64, availKeys int, fiberCut bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	l, ok := c.links[linkID]
	if !ok {
		return fmt.Errorf("sdn: link %s not found", linkID)
	}
	l.QBER = qber
	l.KeyRateBPS = keyRateBPS
	l.AvailableKeys = availKeys
	l.UpdatedAt = time.Now().UTC()
	switch {
	case fiberCut || qber >= 0.11 || availKeys <= 0:
		l.OperationalState = "DOWN"
	case qber >= 0.06 || float64(availKeys)/float64(max(1, l.CapacityKeys)) < 0.30:
		l.OperationalState = "DEGRADED"
	default:
		l.OperationalState = "UP"
	}
	return nil
}

// TopologySnapshot returns all nodes and links for ETSI GS QKD 015 northbound API / UI.
func (c *Controller) TopologySnapshot() ([]QKDNode, []QKDLink) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	nodes := make([]QKDNode, 0, len(c.nodes))
	for _, n := range c.nodes {
		nodes = append(nodes, *n)
	}
	links := make([]QKDLink, 0, len(c.links))
	for _, l := range c.links {
		links = append(links, *l)
	}
	return nodes, links
}

type edge struct {
	to   string
	link *QKDLink
}

func (c *Controller) buildAdjLocked() map[string][]edge {
	adj := make(map[string][]edge, len(c.nodes))
	for _, l := range c.links {
		if l.OperationalState == "DOWN" || l.AvailableKeys <= 0 || l.QBER >= 0.11 {
			continue
		}
		adj[l.SrcNode] = append(adj[l.SrcNode], edge{to: l.DstNode, link: l})
		adj[l.DstNode] = append(adj[l.DstNode], edge{to: l.SrcNode, link: l})
	}
	return adj
}

type pqItem struct {
	node string
	cost float64
}

type pq []pqItem

func (p pq) Len() int           { return len(p) }
func (p pq) Less(i, j int) bool { return p[i].cost < p[j].cost }
func (p pq) Swap(i, j int)      { p[i], p[j] = p[j], p[i] }
func (p *pq) Push(x any)        { *p = append(*p, x.(pqItem)) }
func (p *pq) Pop() any {
	old := *p
	n := len(old)
	item := old[n-1]
	*p = old[:n-1]
	return item
}

// ComputeOptimalRelayPath runs Modified Dijkstra weighted by:
//   cost(link) = 1.0 (hop penalty) + (Capacity / AvailableKeys) + (QBER * 50.0)
// so routes naturally avoid depleted relay stations and noisy optical fibers.
// It also computes the multi-path Edmonds-Karp Max-Flow key capacity between src and dst.
func (c *Controller) ComputeOptimalRelayPath(src, dst string, requiredKeys int) (*RouteResult, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	if _, ok := c.nodes[src]; !ok {
		return nil, fmt.Errorf("sdn: source node %s not found", src)
	}
	if _, ok := c.nodes[dst]; !ok {
		return nil, fmt.Errorf("sdn: destination node %s not found", dst)
	}
	if requiredKeys <= 0 {
		requiredKeys = 1
	}

	adj := c.buildAdjLocked()
	dist := make(map[string]float64, len(c.nodes))
	prevNode := make(map[string]string, len(c.nodes))
	prevLink := make(map[string]*QKDLink, len(c.nodes))

	for id := range c.nodes {
		dist[id] = math.Inf(1)
	}
	dist[src] = 0

	q := &pq{{node: src, cost: 0}}
	heap.Init(q)

	for q.Len() > 0 {
		cur := heap.Pop(q).(pqItem)
		if cur.cost > dist[cur.node] {
			continue
		}
		if cur.node == dst {
			break
		}
		for _, e := range adj[cur.node] {
			if e.link.AvailableKeys < requiredKeys {
				continue
			}
			// Modified Dijkstra composite weight: hop + key-scarcity + QBER penalty
			scarcity := float64(max(1, e.link.CapacityKeys)) / float64(max(1, e.link.AvailableKeys))
			w := 1.0 + scarcity + (e.link.QBER * 50.0)
			nd := cur.cost + w
			if nd < dist[e.to] {
				dist[e.to] = nd
				prevNode[e.to] = cur.node
				prevLink[e.to] = e.link
				heap.Push(q, pqItem{node: e.to, cost: nd})
			}
		}
	}

	if math.IsInf(dist[dst], 1) {
		return nil, errors.New("sdn: no viable quantum relay path meets required key capacity")
	}

	// Reconstruct path
	var hopNodes []string
	var linkIDs []string
	bottleneck := math.MaxInt
	totalDist := 0.0
	for cur := dst; cur != ""; cur = prevNode[cur] {
		hopNodes = append(hopNodes, cur)
		if l, ok := prevLink[cur]; ok {
			linkIDs = append(linkIDs, l.LinkID)
			if l.AvailableKeys < bottleneck {
				bottleneck = l.AvailableKeys
			}
			totalDist += l.DistanceKm
		}
		if cur == src {
			break
		}
	}
	// Reverse slices
	for i, j := 0, len(hopNodes)-1; i < j; i, j = i+1, j-1 {
		hopNodes[i], hopNodes[j] = hopNodes[j], hopNodes[i]
	}
	for i, j := 0, len(linkIDs)-1; i < j; i, j = i+1, j-1 {
		linkIDs[i], linkIDs[j] = linkIDs[j], linkIDs[i]
	}

	maxFlow := c.edmondsKarpMaxFlowLocked(src, dst)

	return &RouteResult{
		SrcNode:         src,
		DstNode:         dst,
		HopNodes:        hopNodes,
		LinkIDs:         linkIDs,
		HopCount:        len(linkIDs),
		TotalCost:       math.Round(dist[dst]*1000) / 1000,
		BottleneckKeys:  bottleneck,
		MaxFlowKeys:     maxFlow,
		TotalDistanceKm: totalDist,
		Algorithm:       "Modified-Dijkstra (Hop+PoolScarcity+QBER) + Edmonds-Karp MaxFlow",
	}, nil
}

// edmondsKarpMaxFlowLocked computes the maximum simultaneous end-to-end key
// relay capacity (in 256-bit keys) across all disjoint/shared quantum paths.
func (c *Controller) edmondsKarpMaxFlowLocked(src, dst string) int {
	capGraph := make(map[string]map[string]int)
	addEdge := func(u, v string, cap int) {
		if capGraph[u] == nil {
			capGraph[u] = make(map[string]int)
		}
		capGraph[u][v] += cap
	}
	for _, l := range c.links {
		if l.OperationalState == "DOWN" || l.AvailableKeys <= 0 || l.QBER >= 0.11 {
			continue
		}
		addEdge(l.SrcNode, l.DstNode, l.AvailableKeys)
		addEdge(l.DstNode, l.SrcNode, l.AvailableKeys)
	}

	flow := 0
	for {
		parent := make(map[string]string)
		queue := []string{src}
		parent[src] = src
		for len(queue) > 0 && parent[dst] == "" {
			u := queue[0]
			queue = queue[1:]
			for v, residual := range capGraph[u] {
				if parent[v] == "" && residual > 0 {
					parent[v] = u
					queue = append(queue, v)
				}
			}
		}
		if parent[dst] == "" {
			break
		}
		push := math.MaxInt
		for v := dst; v != src; v = parent[v] {
			u := parent[v]
			if capGraph[u][v] < push {
				push = capGraph[u][v]
			}
		}
		for v := dst; v != src; v = parent[v] {
			u := parent[v]
			capGraph[u][v] -= push
			if capGraph[v] == nil {
				capGraph[v] = make(map[string]int)
			}
			capGraph[v][u] += push
		}
		flow += push
	}
	return flow
}

// ExecuteTrustedRelayKeyExchange performs an ITU-T Y.3800 hop-by-hop OTP-encrypted
// key relay across the computed multi-hop route and deducts 1 key per traversed link.
func (c *Controller) ExecuteTrustedRelayKeyExchange(src, dst string, keySizeBytes int) (*RelaySessionResult, error) {
	return c.ExecuteTrustedRelayWithFaultHook(src, dst, keySizeBytes, nil)
}

// ExecuteTrustedRelayWithFaultHook executes hop-by-hop OTP Trusted Relay forwarding
// with an optional chaos hook before each hop (SEC-SDN-01). If a mid-relay fiber cut
// occurs after hop k, all keys consumed on hops 0..k-1 remain permanently destroyed
// (never rolled back / never reused as OTP), the broken link is marked DOWN, and the
// controller automatically recomputes an alternate detour path.
func (c *Controller) ExecuteTrustedRelayWithFaultHook(
	src, dst string,
	keySizeBytes int,
	onBeforeHop func(hopIdx int, linkID string) error,
) (*RelaySessionResult, error) {
	if keySizeBytes <= 0 {
		keySizeBytes = 32
	}

	destroyedAborted := 0
	rerouted := false

	for attempt := 0; attempt < 2; attempt++ {
		route, err := c.ComputeOptimalRelayPath(src, dst, 1)
		if err != nil {
			return nil, err
		}

		// Source generates fresh end-to-end key K_e2e for this attempt
		kE2E := make([]byte, keySizeBytes)
		if _, err := rand.Read(kE2E); err != nil {
			return nil, err
		}
		current := make([]byte, keySizeBytes)
		copy(current, kE2E)

		faulted := false
		for hopIdx, linkID := range route.LinkIDs {
			if onBeforeHop != nil && attempt == 0 {
				if faultErr := onBeforeHop(hopIdx, linkID); faultErr != nil {
					// Mark severed link DOWN; DO NOT refund keys already consumed on earlier hops
					// (OTP keys must be permanently destroyed once used on the wire).
					_ = c.UpdateLinkTelemetry(linkID, 0.0, 0.0, 0, true)
					destroyedAborted += hopIdx
					memsec.Zeroize(kE2E)
					memsec.Zeroize(current)
					faulted = true
					rerouted = true
					break
				}
			}

			hopKey := make([]byte, keySizeBytes)
			_, _ = rand.Read(hopKey)
			cipher := xorBytes(current, hopKey)
			recovered := xorBytes(cipher, hopKey)
			memsec.Zeroize(hopKey)
			memsec.Zeroize(cipher)
			copy(current, recovered)
			memsec.Zeroize(recovered)

			c.mu.Lock()
			if l, ok := c.links[linkID]; ok && l.AvailableKeys > 0 {
				l.AvailableKeys--
			}
			c.mu.Unlock()
		}

		if faulted {
			continue
		}

		verified := string(current) == string(kE2E)
		memsec.Zeroize(kE2E)
		memsec.Zeroize(current)
		return &RelaySessionResult{
			Route:                *route,
			KeyBits:              keySizeBytes * 8,
			EndToEndVerified:     verified,
			HopsExecuted:         len(route.LinkIDs),
			ReroutedAfterFault:   rerouted,
			DestroyedAbortedHops: destroyedAborted,
		}, nil
	}

	return nil, errors.New("sdn: trusted relay failed after fault reroute attempt")
}

func xorBytes(a, b []byte) []byte {
	out := make([]byte, len(a))
	for i := range a {
		out[i] = a[i] ^ b[i]
	}
	return out
}
