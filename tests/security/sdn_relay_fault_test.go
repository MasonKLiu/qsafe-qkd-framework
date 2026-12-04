package security

import (
	"errors"
	"testing"

	"qsafe/pkg/sdn"
)

// SEC-SDN-01: SDN Hop-by-Hop OTP Relay Mid-Flight Fiber Cut & Ledger Drift Test.
// Threat ID: T-C1
func TestSDNRelayMidFlightFaultAndLedgerConsistency(t *testing.T) {
	ctrl := sdn.NewDefaultBackboneTopology()

	// Record initial key counts across all links.
	_, linksBefore := ctrl.TopologySnapshot()
	initialByLink := make(map[string]int, len(linksBefore))
	for _, l := range linksBefore {
		initialByLink[l.LinkID] = l.AvailableKeys
	}

	// Capture the planned initial 3-hop route and inject a fiber cut right before Hop 2 (hopIdx == 1).
	initialRoute, err := ctrl.ComputeOptimalRelayPath("KME-TPE", "KME-KHH", 1)
	if err != nil {
		t.Fatalf("initial route computation failed: %v", err)
	}
	if len(initialRoute.LinkIDs) < 2 {
		t.Fatalf("expected multi-hop route, got %v", initialRoute.LinkIDs)
	}
	hop1Link := initialRoute.LinkIDs[0]
	severedHop2Link := initialRoute.LinkIDs[1]

	res, err := ctrl.ExecuteTrustedRelayWithFaultHook("KME-TPE", "KME-KHH", 32, func(hopIdx int, linkID string) error {
		if hopIdx == 1 {
			return errors.New("injected_mid_relay_fiber_cut")
		}
		return nil
	})
	if err != nil {
		t.Fatalf("SEC-SDN-01 FAIL: expected automatic detour after mid-flight fiber cut, got error: %v", err)
	}

	if !res.ReroutedAfterFault || !res.EndToEndVerified {
		t.Fatalf("SEC-SDN-01 FAIL: expected ReroutedAfterFault=true & EndToEndVerified=true, got %+v", res)
	}
	if res.DestroyedAbortedHops != 1 {
		t.Fatalf("SEC-SDN-01 FAIL: expected 1 destroyed hop key from aborted attempt, got %d", res.DestroyedAbortedHops)
	}

	// Verify severed link is marked DOWN and NOT used in the rerouted path.
	for _, lid := range res.Route.LinkIDs {
		if lid == severedHop2Link {
			t.Fatalf("SEC-SDN-01 FAIL: rerouted path still traversed severed link %s", severedHop2Link)
		}
	}

	// Verify exact ledger consistency: Hop 1's aborted OTP key MUST stay deducted (never refunded/reused).
	_, linksAfter := ctrl.TopologySnapshot()
	afterByLink := make(map[string]sdn.QKDLink, len(linksAfter))
	for _, l := range linksAfter {
		afterByLink[l.LinkID] = l
	}

	if afterByLink[severedHop2Link].OperationalState != "DOWN" {
		t.Fatalf("SEC-SDN-01 FAIL: severed link %s expected DOWN, got %s", severedHop2Link, afterByLink[severedHop2Link].OperationalState)
	}

	// Compute expected deductions: 1 for aborted hop1Link + 1 for every link in the successful rerouted path.
	expectedDeducted := map[string]int{hop1Link: 1}
	for _, lid := range res.Route.LinkIDs {
		expectedDeducted[lid]++
	}
	for lid, before := range initialByLink {
		if lid == severedHop2Link {
			continue // severed link zeroed out
		}
		got := afterByLink[lid].AvailableKeys
		want := before - expectedDeducted[lid]
		if got != want {
			t.Fatalf("SEC-SDN-01 FAIL: ledger drift on link %s: got %d keys, want %d (initial=%d deducted=%d)",
				lid, got, want, before, expectedDeducted[lid])
		}
	}
}
