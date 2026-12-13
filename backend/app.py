"""Real Paper backend: FastAPI routes, CORS, issue/verify/revoke logic.

Run: uvicorn app:app --reload --port 8000   (from backend/)
Frontends fetch `${API_BASE_URL}` (default http://localhost:8000).
"""

from __future__ import annotations

import os
import secrets
from datetime import datetime, timezone
from typing import Optional

try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:  # python-dotenv is in requirements, but local mode works without it
    pass

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware

from crypto_service import (
    build_claim,
    digest_hex,
    get_crypto_service,
    sha256_digest,
    sha256_hex,
)
from db_service import get_db_service
from models import (
    BatchIssueRequest,
    BatchIssueResponse,
    Certificate,
    CryptoProof,
    IssueRequest,
    IssueResponse,
    RevokeResponse,
    TamperCheckRequest,
    VerifyResponse,
)

crypto = get_crypto_service()
db = get_db_service()
MODE = "aws" if (crypto.is_aws and db.is_aws) else "local-fallback"
FRONTEND_BASE_URL = os.getenv("FRONTEND_BASE_URL", "http://localhost:5500").rstrip("/")

app = FastAPI(title="Real Paper Verification API")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # hackathon/local frontend origins
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _new_cert_id() -> str:
    while True:
        cert_id = "CERT-" + secrets.token_hex(4).upper()
        if db.get(cert_id) is None:
            return cert_id


def _public_certificate(item: dict) -> Certificate:
    """Public claim fields only -- never email/internal attributes."""
    return Certificate(
        cert_id=item["cert_id"],
        recipient_name=item["recipient_name"],
        role_or_event=item["role_or_event"],
        issuer=item["issuer"],
        issue_date=item["issue_date"],
    )


def _proof(item: dict, signature_valid: bool, computed_hex: Optional[str] = None) -> CryptoProof:
    return CryptoProof(
        algorithm=item["signing_algorithm"],
        key_id=item["kms_key_id"],
        sha256_hash=item["sha256_hex"],
        signature=item["signature_b64"],
        signature_valid=signature_valid,
        computed_sha256_hash=computed_hex if computed_hex is not None else item["sha256_hex"],
        stored_sha256_hash=item["sha256_hex"],
    )


def _evaluate(item: dict, claim: dict) -> tuple[bool, str]:
    """(signature_valid, computed_hex) for `claim` against the stored record.

    Valid only if recomputed hash equals stored hash AND the stored
    signature verifies over the recomputed digest.
    """
    computed_hex = sha256_hex(claim)
    digest = sha256_digest(claim)
    sig_valid = computed_hex == item["sha256_hex"] and crypto.verify(
        digest, item["signature_b64"]
    )
    return sig_valid, computed_hex


def _issue_one(req: IssueRequest) -> IssueResponse:
    cert_id = _new_cert_id()
    claim = build_claim(
        {
            "cert_id": cert_id,
            "recipient_name": req.recipient_name,
            "role_or_event": req.role_or_event,
            "issuer": req.issuer,
            "issue_date": req.issue_date,
        }
    )
    digest = sha256_digest(claim)
    signature_b64 = crypto.sign(digest)

    item = {
        **claim,
        "status": "ACTIVE",
        "revoked_at": None,
        "sha256_hex": digest_hex(digest),
        "signature_b64": signature_b64,
        "signing_algorithm": crypto.algorithm,
        "kms_key_id": crypto.key_id,
        "created_at": _utc_now_iso(),
    }
    if req.email:
        item["recipient_email"] = req.email  # internal only, never returned publicly
    db.put(item)

    return IssueResponse(
        cert_id=cert_id,
        status="ACTIVE",
        verify_url=f"{FRONTEND_BASE_URL}/?id={cert_id}",
        certificate=Certificate(**claim),
        crypto_proof=CryptoProof(
            algorithm=crypto.algorithm,
            key_id=crypto.key_id,
            sha256_hash=item["sha256_hex"],
            signature=signature_b64,
        ),
    )


def _not_found() -> VerifyResponse:
    return VerifyResponse(
        verdict="INVALID",
        status="NOT_FOUND",
        certificate=None,
        revoked_at=None,
        crypto_proof=None,
        reason="NOT_FOUND",
    )


@app.get("/health")
def health() -> dict:
    return {"ok": True, "mode": MODE}


@app.post("/api/certificates/issue", response_model=IssueResponse, response_model_exclude_none=True, status_code=201)
def issue_certificate(req: IssueRequest) -> IssueResponse:
    return _issue_one(req)


@app.post("/api/certificates/issue-batch", response_model=BatchIssueResponse, response_model_exclude_none=True)
def issue_batch(req: BatchIssueRequest) -> BatchIssueResponse:
    return BatchIssueResponse(results=[_issue_one(c) for c in req.certificates])


@app.get("/api/verify", response_model=VerifyResponse)
def verify_certificate(id: str = Query(...)) -> VerifyResponse:
    item = db.get(id)
    if item is None:
        return _not_found()

    claim = build_claim(item)
    sig_valid, computed_hex = _evaluate(item, claim)
    proof = _proof(item, sig_valid, computed_hex)

    if item["status"] == "REVOKED":
        return VerifyResponse(
            verdict="REVOKED",
            status="REVOKED",
            certificate=_public_certificate(item),
            revoked_at=item.get("revoked_at"),
            crypto_proof=proof,
        )
    if not sig_valid:
        return VerifyResponse(
            verdict="INVALID",
            status=item["status"],
            certificate=_public_certificate(item),
            revoked_at=item.get("revoked_at"),
            crypto_proof=proof,
            reason="TAMPERED_OR_INVALID_SIGNATURE",
        )
    return VerifyResponse(
        verdict="VERIFIED",
        status="ACTIVE",
        certificate=_public_certificate(item),
        revoked_at=None,
        crypto_proof=proof,
    )


@app.post("/api/verify/check", response_model=VerifyResponse)
def check_certificate(req: TamperCheckRequest) -> VerifyResponse:
    item = db.get(req.cert_id)
    if item is None:
        return _not_found()

    candidate_fields = req.certificate.model_dump()
    if not candidate_fields.get("cert_id"):
        candidate_fields["cert_id"] = req.cert_id
    candidate = build_claim(candidate_fields)
    sig_valid, computed_hex = _evaluate(item, candidate)

    if not sig_valid:
        return VerifyResponse(
            verdict="INVALID",
            status=item["status"],
            certificate=_public_certificate(item),
            revoked_at=item.get("revoked_at"),
            crypto_proof=_proof(item, False, computed_hex),
            reason="CLAIM_TAMPERED",
        )
    if item["status"] == "REVOKED":
        return VerifyResponse(
            verdict="REVOKED",
            status="REVOKED",
            certificate=_public_certificate(item),
            revoked_at=item.get("revoked_at"),
            crypto_proof=_proof(item, True, computed_hex),
        )
    return VerifyResponse(
        verdict="VERIFIED",
        status="ACTIVE",
        certificate=_public_certificate(item),
        revoked_at=None,
        crypto_proof=_proof(item, True, computed_hex),
    )


@app.post(
    "/api/certificates/{cert_id}/revoke",
    response_model=RevokeResponse,
)
def revoke_certificate(cert_id: str) -> RevokeResponse:
    revoked_at = _utc_now_iso()
    if not db.revoke(cert_id, revoked_at):
        raise HTTPException(status_code=404, detail="Certificate not found")
    return RevokeResponse(cert_id=cert_id, status="REVOKED", revoked_at=revoked_at)
