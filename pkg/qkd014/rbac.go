package qkd014

import (
	"sync"
	"time"
)

// Role defines enterprise RBAC permissions for ETSI GS QKD 014 API consumers (Gap 6).
type Role string

const (
	RoleAdmin       Role = "admin"
	RolePrioritySAE Role = "priority-sae"
	RoleStandardSAE Role = "standard-sae"
	RoleAuditor     Role = "auditor" // Read-only (/status and /metrics only)
)

type tokenBucket struct {
	tokens     float64
	capacity   float64
	refillRate float64 // tokens per second
	lastRefill time.Time
}

// RBACGuard enforces per-SAE role authorization and token-bucket rate limiting.
type RBACGuard struct {
	mu      sync.Mutex
	roles   map[string]Role
	buckets map[string]*tokenBucket
	defaultCap  float64
	defaultRate float64
}

// NewRBACGuard initializes an enterprise RBAC + per-tenant rate limiter.
func NewRBACGuard(defaultBurst, defaultRPS float64) *RBACGuard {
	if defaultBurst <= 0 {
		defaultBurst = 100
	}
	if defaultRPS <= 0 {
		defaultRPS = 50
	}
	return &RBACGuard{
		roles:       make(map[string]Role),
		buckets:     make(map[string]*tokenBucket),
		defaultCap:  defaultBurst,
		defaultRate: defaultRPS,
	}
}

// AssignRole binds an authenticated SAE CommonName to an RBAC role and optional custom RPS limit.
func (g *RBACGuard) AssignRole(saeID string, role Role, burst, rps float64) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.roles[saeID] = role
	if burst > 0 && rps > 0 {
		g.buckets[saeID] = &tokenBucket{
			tokens:     burst,
			capacity:   burst,
			refillRate: rps,
			lastRefill: time.Now(),
		}
	}
}

// Authorize checks whether saeID is permitted to perform action ("status", "enc_keys", "dec_keys").
func (g *RBACGuard) Authorize(saeID, action string) (allowed bool, rateLimited bool) {
	g.mu.Lock()
	defer g.mu.Unlock()

	role, ok := g.roles[saeID]
	if ok && role == RoleAuditor && action != "status" {
		return false, false
	}

	// Token-bucket check for known/tracked SAEs
	b, exists := g.buckets[saeID]
	if !exists {
		if saeID == "" {
			return true, false
		}
		b = &tokenBucket{
			tokens:     g.defaultCap,
			capacity:   g.defaultCap,
			refillRate: g.defaultRate,
			lastRefill: time.Now(),
		}
		g.buckets[saeID] = b
	}

	now := time.Now()
	elapsed := now.Sub(b.lastRefill).Seconds()
	b.tokens = min(b.capacity, b.tokens+elapsed*b.refillRate)
	b.lastRefill = now

	if b.tokens < 1.0 {
		return false, true
	}
	b.tokens -= 1.0
	return true, false
}
