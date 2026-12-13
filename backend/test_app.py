"""Backend regression tests (stdlib unittest, no extra deps).

Run from backend/:  python -m unittest test_app -v
Exercises the route functions directly against the in-memory fallback
store + ephemeral ECDSA key (DEMO_FALLBACK is forced before app import).
"""

import os

os.environ["DEMO_FALLBACK"] = "true"

import unittest

from fastapi import HTTPException
from pydantic import ValidationError

import app as backend
from models import BatchIssueRequest, IssueRequest, TamperCheckRequest


def issue_one(**over):
    req = IssueRequest(**{
        "recipient_name": "Asha Nair",
        "role_or_event": "1st Place — AWS Cloud Track",
        "issuer": "Computer Science Society",
        "issue_date": "2026-12-13",
        "email": "asha@example.edu",
        **over,
    })
    return backend.issue_certificate(req)


class RealPaperTest(unittest.TestCase):
    def test_issue_verify_happy_path_no_email_leak(self):
        issued = issue_one()
        self.assertTrue(issued.cert_id.startswith("CERT-"))
        self.assertEqual(issued.status, "ACTIVE")
        self.assertIn(issued.cert_id, issued.verify_url)
        v = backend.verify_certificate(id=issued.cert_id)
        self.assertEqual(v.verdict, "VERIFIED")
        self.assertEqual(v.status, "ACTIVE")
        self.assertTrue(v.crypto_proof.signature_valid)
        dumped = v.model_dump_json()
        self.assertNotIn("asha@example.edu", dumped)
        self.assertNotIn("recipient_email", dumped)

    def test_tamper_check_with_and_without_nested_cert_id(self):
        issued = issue_one()
        claim = issued.certificate.model_dump()
        claim["role_or_event"] = "Grand Winner"
        # Backend contract: cert_id present in nested claim.
        r1 = backend.check_certificate(
            TamperCheckRequest(cert_id=issued.cert_id, certificate=claim))
        self.assertEqual((r1.verdict, r1.reason), ("INVALID", "CLAIM_TAMPERED"))
        self.assertFalse(r1.crypto_proof.signature_valid)
        self.assertNotEqual(r1.crypto_proof.computed_sha256_hash,
                            r1.crypto_proof.stored_sha256_hash)
        # Frontend contract: cert_id omitted from nested claim.
        claim2 = {k: v for k, v in claim.items() if k != "cert_id"}
        r2 = backend.check_certificate(
            TamperCheckRequest(cert_id=issued.cert_id, certificate=claim2))
        self.assertEqual((r2.verdict, r2.reason), ("INVALID", "CLAIM_TAMPERED"))
        # Untampered claim still verifies.
        r3 = backend.check_certificate(TamperCheckRequest(
            cert_id=issued.cert_id,
            certificate=issued.certificate.model_dump()))
        self.assertEqual(r3.verdict, "VERIFIED")

    def test_revoke_then_verify_revoked_and_unknown_ids(self):
        issued = issue_one()
        revoked = backend.revoke_certificate(issued.cert_id)
        self.assertEqual(revoked.status, "REVOKED")
        self.assertTrue(revoked.revoked_at.endswith("Z"))
        v = backend.verify_certificate(id=issued.cert_id)
        self.assertEqual(v.verdict, "REVOKED")
        self.assertEqual(v.revoked_at, revoked.revoked_at)
        nf = backend.verify_certificate(id="CERT-NOPE0000")
        self.assertEqual((nf.verdict, nf.status, nf.certificate),
                         ("INVALID", "NOT_FOUND", None))
        with self.assertRaises(HTTPException) as ctx:
            backend.revoke_certificate("CERT-NOPE0000")
        self.assertEqual(ctx.exception.status_code, 404)

    def test_batch_and_validation(self):
        batch = backend.issue_batch(BatchIssueRequest(certificates=[
            IssueRequest(recipient_name=f"P{i}", role_or_event="Attendee",
                         issuer="CS Society", issue_date="2026-12-13")
            for i in range(3)]))
        self.assertEqual(len(batch.results), 3)
        self.assertEqual(len({r.cert_id for r in batch.results}), 3)
        with self.assertRaises(ValidationError):
            BatchIssueRequest(certificates=[])
        with self.assertRaises(ValidationError):
            issue_one(recipient_name="   ")
        with self.assertRaises(ValidationError):
            issue_one(issue_date="13-12-2026")


if __name__ == "__main__":
    unittest.main()
