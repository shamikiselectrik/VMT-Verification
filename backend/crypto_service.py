"""Canonicalization, SHA-256, and signing/verification.

Primary path: AWS KMS asymmetric ECC_NIST_P256, `MessageType="DIGEST"`,
algorithm `ECDSA_SHA_256` (raw 32-byte digest in, no double-hashing).

Fallback (`DEMO_FALLBACK`/`DEMO_MODE` truthy, or KMS not configured):
an ephemeral ECDSA P-256 keypair held only in memory. Signatures made
this way die with the process -- fine for local/demo, never for prod.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from typing import Mapping

CLAIM_KEYS = ("cert_id", "recipient_name", "role_or_event", "issuer", "issue_date")
DEFAULT_ALGORITHM = "ECDSA_SHA_256"
LOCAL_KEY_ID = "local-dev-ephemeral-key"


def _truthy(value: str | None) -> bool:
    return (value or "").strip().lower() in {"1", "true", "yes", "on"}


def demo_fallback_requested() -> bool:
    return _truthy(os.getenv("DEMO_FALLBACK")) or _truthy(os.getenv("DEMO_MODE"))


def kms_configured() -> bool:
    return bool(os.getenv("KMS_KEY_ID", "").strip()) and not demo_fallback_requested()


def configured_algorithm() -> str:
    return os.getenv("KMS_SIGNING_ALGORITHM", DEFAULT_ALGORITHM).strip() or DEFAULT_ALGORITHM


def build_claim(fields: Mapping[str, str]) -> dict[str, str]:
    """The exact 5-key canonical claim, all stripped strings."""
    return {k: str(fields[k]).strip() for k in CLAIM_KEYS}


def canonical_bytes(claim: Mapping[str, str]) -> bytes:
    return json.dumps(
        build_claim(claim), sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def sha256_digest(claim: Mapping[str, str]) -> bytes:
    return hashlib.sha256(canonical_bytes(claim)).digest()


def sha256_hex(claim: Mapping[str, str]) -> str:
    return hashlib.sha256(canonical_bytes(claim)).hexdigest()


def digest_hex(digest: bytes) -> str:
    return digest.hex()


class CryptoService:
    """Signs/verifies digests. Subclasses set `key_id` and `algorithm`."""

    key_id: str = LOCAL_KEY_ID
    algorithm: str = DEFAULT_ALGORITHM
    is_aws: bool = False

    def sign(self, digest: bytes) -> str:
        """Return base64 signature over the raw 32-byte digest."""
        raise NotImplementedError

    def verify(self, digest: bytes, signature_b64: str) -> bool:
        raise NotImplementedError


class LocalCryptoService(CryptoService):
    def __init__(self) -> None:
        from cryptography.hazmat.primitives.asymmetric import ec

        self._private_key = ec.generate_private_key(ec.SECP256R1())
        self.algorithm = configured_algorithm()
        self.key_id = LOCAL_KEY_ID

    def sign(self, digest: bytes) -> str:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, utils

        sig = self._private_key.sign(
            digest, ec.ECDSA(utils.Prehashed(hashes.SHA256()))
        )
        return base64.b64encode(sig).decode("ascii")

    def verify(self, digest: bytes, signature_b64: str) -> bool:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, utils

        try:
            sig = base64.b64decode(signature_b64, validate=True)
            self._private_key.public_key().verify(
                sig, digest, ec.ECDSA(utils.Prehashed(hashes.SHA256()))
            )
            return True
        except (InvalidSignature, ValueError):
            return False


class KmsCryptoService(CryptoService):
    is_aws = True

    def __init__(self) -> None:
        self.key_id = os.environ["KMS_KEY_ID"].strip()
        self.algorithm = configured_algorithm()
        self._kms = None  # lazy: don't require boto3/creds in fallback mode

    @property
    def kms(self):
        if self._kms is None:
            import boto3

            region = os.getenv("AWS_REGION") or os.getenv("AWS_DEFAULT_REGION") or None
            self._kms = boto3.client("kms", region_name=region)
        return self._kms

    def sign(self, digest: bytes) -> str:
        resp = self.kms.sign(
            KeyId=self.key_id,
            Message=digest,
            MessageType="DIGEST",
            SigningAlgorithm=self.algorithm,
        )
        return base64.b64encode(resp["Signature"]).decode("ascii")

    def verify(self, digest: bytes, signature_b64: str) -> bool:
        try:
            sig = base64.b64decode(signature_b64, validate=True)
        except ValueError:
            return False
        try:
            resp = self.kms.verify(
                KeyId=self.key_id,
                Message=digest,
                MessageType="DIGEST",
                Signature=sig,
                SigningAlgorithm=self.algorithm,
            )
            return resp.get("SignatureValid") is True
        except Exception as exc:  # KMSInvalidSignatureException et al.
            code = getattr(exc, "response", {}).get("Error", {}).get("Code", "")
            if "InvalidSignature" in code:
                return False
            raise


def get_crypto_service() -> CryptoService:
    if kms_configured():
        return KmsCryptoService()
    return LocalCryptoService()
