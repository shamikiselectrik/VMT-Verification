"""Request/response schemas for the Real Paper backend.

Field names here are the exact JSON contract the frontend targets.
Public `Certificate` is deliberately limited to the 5 claim fields:
`email` is accepted on issue but never part of a public/verify response.
"""

from __future__ import annotations

from datetime import date
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field, field_validator


class CertificateStatus(str, Enum):
    ACTIVE = "ACTIVE"
    REVOKED = "REVOKED"
    NOT_FOUND = "NOT_FOUND"


class Verdict(str, Enum):
    VERIFIED = "VERIFIED"
    REVOKED = "REVOKED"
    INVALID = "INVALID"


def _stripped_non_empty(v: str) -> str:
    v = v.strip()
    if not v:
        raise ValueError("must not be empty")
    return v


def _valid_issue_date(v: str) -> str:
    v = v.strip()
    try:
        parsed = date.fromisoformat(v)
    except ValueError:
        raise ValueError("issue_date must be YYYY-MM-DD") from None
    # Reject non-canonical forms fromisoformat may accept on newer Pythons.
    if parsed.isoformat() != v:
        raise ValueError("issue_date must be YYYY-MM-DD")
    return v


class Certificate(BaseModel):
    """Public claim fields (the canonical claim signed at issue)."""

    cert_id: str
    recipient_name: str
    role_or_event: str
    issuer: str
    issue_date: str

    _strip = field_validator(
        "cert_id", "recipient_name", "role_or_event", "issuer", mode="after"
    )(_stripped_non_empty)
    _date = field_validator("issue_date", mode="after")(_valid_issue_date)


class IssueRequest(BaseModel):
    recipient_name: str
    role_or_event: str
    issuer: str
    issue_date: str
    email: Optional[str] = None

    _strip = field_validator(
        "recipient_name", "role_or_event", "issuer", mode="after"
    )(_stripped_non_empty)
    _date = field_validator("issue_date", mode="after")(_valid_issue_date)

    @field_validator("email", mode="after")
    @classmethod
    def _strip_email(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        v = v.strip()
        return v or None


class BatchIssueRequest(BaseModel):
    certificates: list[IssueRequest] = Field(..., min_length=1, max_length=100)


class CryptoProof(BaseModel):
    algorithm: str
    key_id: str
    sha256_hash: str
    signature: str
    signature_valid: Optional[bool] = None
    computed_sha256_hash: Optional[str] = None
    stored_sha256_hash: Optional[str] = None


class IssueResponse(BaseModel):
    cert_id: str
    status: str
    verify_url: str
    certificate: Certificate
    crypto_proof: CryptoProof


class BatchIssueResponse(BaseModel):
    results: list[IssueResponse]


class VerifyResponse(BaseModel):
    verdict: str
    status: str
    certificate: Optional[Certificate] = None
    revoked_at: Optional[str] = None
    crypto_proof: Optional[CryptoProof] = None
    reason: Optional[str] = None


class TamperCheckCertificate(BaseModel):
    """Claim submitted to POST /api/verify/check.

    `cert_id` is optional here: the top-level `cert_id` is authoritative
    and is filled in when the nested claim omits it (frontend contract
    sends the 4 claim fields nested; backend contract includes cert_id).
    If both are present and differ, the hash simply won't match.
    """

    cert_id: Optional[str] = None
    recipient_name: str
    role_or_event: str
    issuer: str
    issue_date: str

    _strip = field_validator(
        "recipient_name", "role_or_event", "issuer", mode="after"
    )(_stripped_non_empty)
    _date = field_validator("issue_date", mode="after")(_valid_issue_date)

    @field_validator("cert_id", mode="after")
    @classmethod
    def _strip_cert_id(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        v = v.strip()
        return v or None


class TamperCheckRequest(BaseModel):
    cert_id: str
    certificate: TamperCheckCertificate

    _strip = field_validator("cert_id", mode="after")(_stripped_non_empty)


class RevokeResponse(BaseModel):
    cert_id: str
    status: str
    revoked_at: str
