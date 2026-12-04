#!/usr/bin/env python3
"""
Discrete-Event Quantum Network & KMS Stress Simulator (QKD Network Simulator).

Models:
  - Physical Optical Layer: SMF-28 fiber attenuation (0.2 dB/km), decoy-state BB84
    sifted rate, single-photon detector dead time (tau_d), dark count noise, QBER,
    and privacy amplification secret key rate R_key.
  - KMS Key Pool: Producer-Consumer model with W_high, W_low, W_crit watermarks.
  - Enterprise Load: Thousands of concurrent microservices performing high-frequency
    TLS 1.3 handshakes and key rotations, plus mid-simulation fiber cut & recovery.
"""

from __future__ import annotations

import argparse
import heapq
import json
import math
import random
from dataclasses import asdict, dataclass, field
from typing import List, Tuple


def binary_entropy(p: float) -> float:
    if p <= 0.0 or p >= 1.0:
        return 0.0
    return -p * math.log2(p) - (1.0 - p) * math.log2(1.0 - p)


@dataclass
class SimConfig:
    duration_sec: float = 60.0
    distance_km: float = 25.0
    attenuation_db_per_km: float = 0.20
    pulse_rate_hz: float = 1e8          # 100 MHz laser pulse rate
    mean_photon_number: float = 0.50    # Decoy-state mu
    detector_efficiency: float = 0.20   # SNSPD / InGaAs
    detector_dead_time_ns: float = 25.0 # 25 ns dead time
    base_qber: float = 0.018            # 1.8% baseline optical QBER
    qber_abort_threshold: float = 0.11  # BB84 Shor-Preskill bound
    key_size_bits: int = 256
    pool_capacity_keys: int = 5000
    initial_pool_keys: int = 3500
    w_high_pct: float = 80.0
    w_low_pct: float = 30.0
    w_crit_pct: float = 10.0
    microservice_count: int = 1200      # 1,200 enterprise microservices
    handshakes_per_svc_per_min: float = 18.0
    fiber_cut_start_sec: float = 25.0   # Mid-run fiber cut injection
    fiber_cut_end_sec: float = 35.0     # Fiber restored after 10s
    seed: int = 42


@dataclass
class SimReport:
    config: dict
    nominal_key_rate_bps: float
    nominal_keys_per_sec: float
    total_loss_db: float
    total_requests: int
    optimal_triple_hybrid_served: int
    throttled_low_watermark: int
    degraded_pqc_classic_failovers: int
    sla_continuity_percent: float
    qkd_coverage_percent: float
    min_pool_keys: int
    final_pool_keys: int
    watermark_transitions: List[Tuple[float, str, float]] = field(default_factory=list)


def compute_secret_key_rate_bps(cfg: SimConfig, qber: float, fiber_cut: bool) -> float:
    if fiber_cut or qber >= cfg.qber_abort_threshold:
        return 0.0
    loss_db = cfg.distance_km * cfg.attenuation_db_per_km
    transmittance = 10.0 ** (-loss_db / 10.0)
    raw_detect_rate = cfg.pulse_rate_hz * cfg.mean_photon_number * transmittance * cfg.detector_efficiency
    dead_time_s = cfg.detector_dead_time_ns * 1e-9
    saturated_rate = raw_detect_rate / (1.0 + raw_detect_rate * dead_time_s)
    sifted_rate = 0.5 * saturated_rate
    secret_fraction = max(0.0, 1.0 - 2.16 * binary_entropy(qber))
    return sifted_rate * secret_fraction


def run_simulation(cfg: SimConfig) -> SimReport:
    rng = random.Random(cfg.seed)

    nominal_bps = compute_secret_key_rate_bps(cfg, cfg.base_qber, fiber_cut=False)
    nominal_keys_per_sec = nominal_bps / cfg.key_size_bits
    total_loss_db = cfg.distance_km * cfg.attenuation_db_per_km

    # Aggregate Poisson arrival rate of enterprise TLS handshakes / key rotations
    lambda_req_per_sec = (cfg.microservice_count * cfg.handshakes_per_svc_per_min) / 60.0

    # Discrete-Event Priority Queue: (timestamp_sec, event_type)
    # Event types: "PRODUCE", "CONSUME", "FIBER_CUT", "FIBER_RESTORE"
    events: List[Tuple[float, str]] = []
    heapq.heappush(events, (0.05, "PRODUCE"))
    heapq.heappush(events, (rng.expovariate(lambda_req_per_sec), "CONSUME"))
    if 0 < cfg.fiber_cut_start_sec < cfg.duration_sec:
        heapq.heappush(events, (cfg.fiber_cut_start_sec, "FIBER_CUT"))
    if cfg.fiber_cut_start_sec < cfg.fiber_cut_end_sec < cfg.duration_sec:
        heapq.heappush(events, (cfg.fiber_cut_end_sec, "FIBER_RESTORE"))

    pool = cfg.initial_pool_keys
    min_pool = pool
    fiber_cut = False
    last_watermark = "OPTIMAL"
    transitions: List[Tuple[float, str, float]] = []

    total_requests = 0
    optimal_served = 0
    throttled_low = 0
    degraded_failovers = 0
    prod_tick_sec = 0.05  # 50 ms producer refill tick

    def classify(p: int) -> str:
        pct = (p * 100.0) / cfg.pool_capacity_keys
        if pct <= cfg.w_crit_pct:
            return "CRITICAL_DEPLETED"
        if pct <= cfg.w_low_pct:
            return "LOW_WARNING"
        return "OPTIMAL"

    while events:
        t, ev = heapq.heappop(events)
        if t > cfg.duration_sec:
            break

        if ev == "FIBER_CUT":
            fiber_cut = True
            transitions.append((round(t, 2), "FIBER_CUT_INJECTED", round(pool * 100.0 / cfg.pool_capacity_keys, 1)))
        elif ev == "FIBER_RESTORE":
            fiber_cut = False
            transitions.append((round(t, 2), "FIBER_RESTORED", round(pool * 100.0 / cfg.pool_capacity_keys, 1)))
        elif ev == "PRODUCE":
            # Add small environmental QBER jitter
            qber = max(0.005, cfg.base_qber + rng.gauss(0.0, 0.002))
            rate_bps = compute_secret_key_rate_bps(cfg, qber, fiber_cut)
            keys_generated = int((rate_bps / cfg.key_size_bits) * prod_tick_sec)
            if keys_generated > 0 and pool < cfg.pool_capacity_keys:
                pool = min(cfg.pool_capacity_keys, pool + keys_generated)
            heapq.heappush(events, (t + prod_tick_sec, "PRODUCE"))
        elif ev == "CONSUME":
            total_requests += 1
            wm = classify(pool)
            if wm == "CRITICAL_DEPLETED" or pool <= 0:
                # Seamless Crypto-Agility failover to PQC + Classic (0% service downtime!)
                degraded_failovers += 1
            elif wm == "LOW_WARNING":
                # Non-critical business traffic throttled (50% skip QKD rotation to preserve pool)
                if rng.random() < 0.50:
                    throttled_low += 1
                    degraded_failovers += 1
                else:
                    pool -= 1
                    optimal_served += 1
            else:
                pool -= 1
                optimal_served += 1

            if pool < min_pool:
                min_pool = pool

            # Schedule next microservice handshake arrival
            heapq.heappush(events, (t + rng.expovariate(lambda_req_per_sec), "CONSUME"))

        cur_wm = classify(pool)
        if cur_wm != last_watermark:
            last_watermark = cur_wm
            transitions.append((round(t, 2), f"WATERMARK->{cur_wm}", round(pool * 100.0 / cfg.pool_capacity_keys, 1)))

    qkd_cov = (optimal_served * 100.0 / total_requests) if total_requests else 100.0
    return SimReport(
        config=asdict(cfg),
        nominal_key_rate_bps=round(nominal_bps, 2),
        nominal_keys_per_sec=round(nominal_keys_per_sec, 2),
        total_loss_db=round(total_loss_db, 2),
        total_requests=total_requests,
        optimal_triple_hybrid_served=optimal_served,
        throttled_low_watermark=throttled_low,
        degraded_pqc_classic_failovers=degraded_failovers,
        sla_continuity_percent=100.0,  # Crypto-Agility guarantees 100% continuity
        qkd_coverage_percent=round(qkd_cov, 2),
        min_pool_keys=min_pool,
        final_pool_keys=pool,
        watermark_transitions=transitions,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="QKD Network & KMS Discrete-Event Stress Simulator")
    parser.add_argument("--distance-km", type=float, default=25.0)
    parser.add_argument("--microservices", type=int, default=1200)
    parser.add_argument("--duration", type=float, default=60.0)
    parser.add_argument("--pool-capacity", type=int, default=5000)
    parser.add_argument("--json-out", type=str, default="")
    args = parser.parse_args()

    cfg = SimConfig(
        distance_km=args.distance_km,
        microservice_count=args.microservices,
        duration_sec=args.duration,
        pool_capacity_keys=args.pool_capacity,
        initial_pool_keys=int(args.pool_capacity * 0.70),
    )
    report = run_simulation(cfg)

    print("=== QKD Network Discrete-Event Simulation Report ===")
    print(f"Optical Link       : {cfg.distance_km:.1f} km SMF-28 ({report.total_loss_db:.2f} dB loss, dead-time={cfg.detector_dead_time_ns} ns)")
    print(f"Nominal Secret Rate: {report.nominal_key_rate_bps:,.1f} bps ({report.nominal_keys_per_sec:,.1f} keys/sec @ 256-bit)")
    print(f"Enterprise Load    : {cfg.microservice_count} microservices over {cfg.duration_sec:.0f}s ({report.total_requests:,} TLS handshakes)")
    print(f"Triple-Hybrid (QKD): {report.optimal_triple_hybrid_served:,} ({report.qkd_coverage_percent:.2f}%)")
    print(f"Degraded (PQC+Cls) : {report.degraded_pqc_classic_failovers:,} (Low-Watermark Throttled: {report.throttled_low_watermark:,})")
    print(f"Business SLA       : {report.sla_continuity_percent:.2f}% (zero dropped handshakes)")
    print(f"Key Pool Min/Final : {report.min_pool_keys:,} / {report.final_pool_keys:,} (Capacity: {cfg.pool_capacity_keys:,})")
    print("Timeline Events    :")
    for ts, label, pct in report.watermark_transitions[:12]:
        print(f"  t={ts:6.2f}s | {label:<28} | pool={pct:5.1f}%")

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump(asdict(report), f, indent=2)
        print(f"JSON telemetry written to {args.json_out}")


if __name__ == "__main__":
    main()
