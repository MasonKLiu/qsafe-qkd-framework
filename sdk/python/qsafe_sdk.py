"""
Quantum-Safe Python Enterprise SDK (ETSI GS QKD 014 + Triple-Hybrid HKDF-SHA3-256).

Zero external dependencies — uses Python 3.15 stdlib (ssl, urllib, hashlib, hmac)
so microservices and AI/ML pipelines can integrate QKD + PQC Hybrid KDF immediately.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import List, Optional, Tuple


@dataclass
class DeliveredKey:
    key_id: str
    key_bytes: bytes

    def zeroize(self) -> None:
        # Overwrite mutable copy if present; in CPython bytes are immutable, so release ref.
        self.key_bytes = b""


class ETSIQKD014Client:
    """Standards-compliant ETSI GS QKD 014 mTLS REST client."""

    def __init__(
        self,
        base_url: str,
        ca_cert_path: Optional[str] = None,
        client_cert_path: Optional[str] = None,
        client_key_path: Optional[str] = None,
        timeout: float = 5.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.ssl_ctx = ssl.create_default_context(cafile=ca_cert_path)
        self.ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        if client_cert_path and client_key_path:
            self.ssl_ctx.load_cert_chain(certfile=client_cert_path, keyfile=client_key_path)

    def _request_json(self, method: str, path: str, payload: Optional[dict] = None) -> dict:
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {"Content-Type": "application/json"} if data is not None else {}
        req = urllib.request.Request(
            f"{self.base_url}{path}",
            data=data,
            headers=headers,
            method=method,
        )
        with urllib.request.urlopen(req, context=self.ssl_ctx, timeout=self.timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def status(self, slave_sae_id: str) -> dict:
        return self._request_json("GET", f"/api/v1/keys/{slave_sae_id}/status")

    def get_enc_keys(self, slave_sae_id: str, number: int = 1, size: int = 256) -> List[DeliveredKey]:
        body = self._request_json(
            "POST",
            f"/api/v1/keys/{slave_sae_id}/enc_keys",
            {"number": number, "size": size, "additional_slave_SAE_IDs": []},
        )
        return [
            DeliveredKey(key_id=k["key_ID"], key_bytes=base64.b64decode(k["key"]))
            for k in body.get("keys", [])
        ]

    def get_dec_keys(self, master_sae_id: str, key_ids: List[str]) -> List[DeliveredKey]:
        body = self._request_json(
            "POST",
            f"/api/v1/keys/{master_sae_id}/dec_keys",
            {"key_IDs": [{"key_ID": kid} for kid in key_ids]},
        )
        return [
            DeliveredKey(key_id=k["key_ID"], key_bytes=base64.b64decode(k["key"]))
            for k in body.get("keys", [])
        ]


def hkdf_sha3_256(salt: bytes, ikm: bytes, info: bytes, length: int = 32) -> bytes:
    """RFC 5869 HKDF using NIST FIPS 202 SHA3-256."""
    if not salt:
        salt = b"\x00" * 32
    prk = hmac.new(salt, ikm, hashlib.sha3_256).digest()
    okm = bytearray()
    t = b""
    counter = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha3_256).digest()
        okm.extend(t)
        counter += 1
    return bytes(okm[:length])


def derive_triple_hybrid_key(
    salt: bytes,
    k_qkd: bytes,
    k_pqc: bytes,
    k_classic: bytes,
    context_info: str,
    length: int = 32,
) -> bytes:
    """
    K_session = HKDF-Expand(HKDF-Extract(Salt, K_QKD || K_PQC || K_Classic), ContextInfo, L)
    """
    ikm = k_qkd + k_pqc + k_classic
    return hkdf_sha3_256(salt, ikm, context_info.encode("utf-8"), length)


class QuantumKeyProvider:
    """
    High-level Python application middleware that transparently fetches QKD keys
    and gracefully falls back to DEGRADED_QKD (PQC + Classic) on link outage.
    """

    def __init__(self, kme_client: Optional[ETSIQKD014Client], slave_sae_id: str) -> None:
        self.kme_client = kme_client
        self.slave_sae_id = slave_sae_id

    def derive_session_key(
        self,
        k_pqc: bytes,
        k_classic: bytes,
        salt: bytes,
        context_label: str = "python-microservice",
    ) -> Tuple[bytes, Optional[str], str]:
        qkd_bytes = b""
        key_id: Optional[str] = None
        mode = "OPTIMAL"

        if self.kme_client is not None:
            try:
                keys = self.kme_client.get_enc_keys(self.slave_sae_id, number=1, size=256)
                if keys:
                    qkd_bytes = keys[0].key_bytes
                    key_id = keys[0].key_id
            except (urllib.error.URLError, TimeoutError, OSError):
                mode = "DEGRADED_QKD"
        else:
            mode = "DEGRADED_QKD"

        if not qkd_bytes:
            mode = "DEGRADED_QKD"

        session_key = derive_triple_hybrid_key(
            salt=salt,
            k_qkd=qkd_bytes,
            k_pqc=k_pqc,
            k_classic=k_classic,
            context_info=f"QSAFE-PY-v1|{mode}|{context_label}",
            length=32,
        )
        return session_key, key_id, mode
