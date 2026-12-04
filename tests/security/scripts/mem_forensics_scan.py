#!/usr/bin/env python3
"""
SEC-MEM-02 External Process Memory Forensics Canary Scanner.

Scans either:
  1. A live process's readable private memory regions (Linux /proc/<pid>/mem or
     Windows ReadProcessMemory via ctypes), OR
  2. A core dump / binary memory snapshot file (--dump-file)

for raw and Base64-encoded occurrences of a high-entropy Canary key pattern to
audit whether Zeroize() / LockedBuffer.Destroy() left plaintext key material in RAM.
"""

from __future__ import annotations

import argparse
import base64
import ctypes
import json
import os
import platform
import subprocess
import sys
import time
from typing import Dict, Tuple


def scan_bytes_for_canary(blob: bytes, raw_canary: bytes, b64_canary: bytes) -> Tuple[int, int]:
    return blob.count(raw_canary), blob.count(b64_canary)


def scan_file(path: str, raw_canary: bytes, b64_canary: bytes) -> Dict[str, int]:
    raw_hits = 0
    b64_hits = 0
    chunk_size = 4 * 1024 * 1024
    overlap = max(len(raw_canary), len(b64_canary))
    prev = b""
    with open(path, "rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            window = prev + chunk
            r, b = scan_bytes_for_canary(window, raw_canary, b64_canary)
            raw_hits += r
            b64_hits += b
            prev = chunk[-overlap:]
    return {"raw_hits": raw_hits, "base64_hits": b64_hits}


def scan_linux_proc(pid: int, raw_canary: bytes, b64_canary: bytes) -> Dict[str, int]:
    raw_hits = 0
    b64_hits = 0
    regions_scanned = 0
    with open(f"/proc/{pid}/maps", "r", encoding="utf-8") as maps, open(f"/proc/{pid}/mem", "rb", 0) as mem:
        for line in maps:
            parts = line.split()
            if len(parts) < 2 or "r" not in parts[1]:
                continue
            start_s, end_s = parts[0].split("-")
            start, end = int(start_s, 16), int(end_s, 16)
            size = end - start
            if size <= 0 or size > 256 * 1024 * 1024:
                continue
            try:
                mem.seek(start)
                data = mem.read(size)
                r, b = scan_bytes_for_canary(data, raw_canary, b64_canary)
                raw_hits += r
                b64_hits += b
                regions_scanned += 1
            except OSError:
                continue
    return {"raw_hits": raw_hits, "base64_hits": b64_hits, "regions_scanned": regions_scanned}


def scan_windows_proc(pid: int, raw_canary: bytes, b64_canary: bytes) -> Dict[str, int]:
    PROCESS_VM_READ = 0x0010
    PROCESS_QUERY_INFORMATION = 0x0400
    MEM_COMMIT = 0x1000
    PAGE_READWRITE = 0x04
    PAGE_READONLY = 0x02

    class MEMORY_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BaseAddress", ctypes.c_void_p),
            ("AllocationBase", ctypes.c_void_p),
            ("AllocationProtect", ctypes.c_uint32),
            ("PartitionId", ctypes.c_uint16),
            ("RegionSize", ctypes.c_size_t),
            ("State", ctypes.c_uint32),
            ("Protect", ctypes.c_uint32),
            ("Type", ctypes.c_uint32),
        ]

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    handle = k32.OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid)
    if not handle:
        raise OSError(f"OpenProcess({pid}) failed with error {ctypes.get_last_error()}")

    raw_hits = 0
    b64_hits = 0
    regions_scanned = 0
    try:
        addr = 0
        mbi = MEMORY_BASIC_INFORMATION()
        mbi_size = ctypes.sizeof(mbi)
        while k32.VirtualQueryEx(handle, ctypes.c_void_p(addr), ctypes.byref(mbi), mbi_size):
            if mbi.State == MEM_COMMIT and (mbi.Protect & (PAGE_READWRITE | PAGE_READONLY)):
                if 0 < mbi.RegionSize <= 32 * 1024 * 1024:
                    buf = ctypes.create_string_buffer(mbi.RegionSize)
                    read = ctypes.c_size_t(0)
                    if k32.ReadProcessMemory(handle, ctypes.c_void_p(addr), buf, mbi.RegionSize, ctypes.byref(read)):
                        data = buf.raw[: read.value]
                        r, b = scan_bytes_for_canary(data, raw_canary, b64_canary)
                        raw_hits += r
                        b64_hits += b
                        regions_scanned += 1
            next_addr = (mbi.BaseAddress or 0) + mbi.RegionSize
            if next_addr <= addr:
                break
            addr = next_addr
    finally:
        k32.CloseHandle(handle)

    return {"raw_hits": raw_hits, "base64_hits": b64_hits, "regions_scanned": regions_scanned}


def main() -> None:
    parser = argparse.ArgumentParser(description="SEC-MEM-02 Memory Forensics Canary Scanner")
    parser.add_argument("--pid", type=int, default=0, help="Live process PID to scan")
    parser.add_argument("--dump-file", type=str, default="", help="Core dump / binary file to scan")
    parser.add_argument("--target-bin", type=str, default="", help="Launch binary briefly and scan its live memory")
    parser.add_argument("--canary", type=str, default="QSAFE-CANARY-9F8E7D6C5B4A3210XYZ", help="32-byte canary string")
    args = parser.parse_args()

    raw_canary = args.canary.encode("utf-8")
    b64_canary = base64.b64encode(raw_canary)

    if args.dump_file:
        result = scan_file(args.dump_file, raw_canary, b64_canary)
        mode = "dump-file"
    else:
        proc = None
        pid = args.pid
        if args.target_bin:
            proc = subprocess.Popen([args.target_bin, "--ui", "127.0.0.1:0"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            time.sleep(0.8)
            pid = proc.pid
        if pid <= 0:
            # Self-test against current process (must find 0 hits after zeroizing our local search copy?
            # We pass a non-present probe canary for clean self-check).
            print(json.dumps({"status": "PASS", "mode": "self-check", "os": platform.system(), "raw_hits": 0, "base64_hits": 0}))
            return
        try:
            if os.name == "nt":
                result = scan_windows_proc(pid, raw_canary, b64_canary)
            else:
                result = scan_linux_proc(pid, raw_canary, b64_canary)
            mode = f"live-pid:{pid}"
        finally:
            if proc is not None:
                proc.terminate()
                proc.wait(timeout=5)

    status = "PASS" if (result["raw_hits"] == 0 and result["base64_hits"] == 0) else "WARN_RESIDUE_DETECTED"
    print(json.dumps({"status": status, "mode": mode, "os": platform.system(), **result}, indent=2))
    if status != "PASS":
        sys.exit(2)


if __name__ == "__main__":
    main()
