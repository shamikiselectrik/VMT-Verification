# Real Paper — Verifiable Certificates

**Track 4 · AWS Hackathon** · Anyone can check a certificate is real, in seconds.

## The problem

Event certificates and letters are easy to fake — change a name, a prize, or a
date in any document editor and there's no easy way for a recruiter, a college
office, or an event organizer to know it's genuine. Confirming one by phone or
email is slow for everyone involved.

## The idea

When an organizer issues a certificate with Real Paper, two things happen
automatically:

1. **A fingerprint of the certificate's contents** (a SHA-256 hash of the
   recipient, role/event, issuer, issue date, and certificate ID) is created.
   Change even one character later and the fingerprint no longer matches.
2. **That fingerprint is digitally signed** with a private key held in
   AWS KMS (Amazon's key-management service), so only the real issuer's system
   could have produced a valid signature.

The certificate gets a **QR code** and a **Verify Now** button. Anyone who
scans or clicks gets an instant, clear answer:

- ✅ **VERIFIED & ACTIVE** — genuine and still valid
- 🟠 **REVOKED / WITHDRAWN** — the issuer took it back
- ❌ **INVALID / TAMPERED** — doesn't match what was issued (or doesn't exist)

## Privacy by design

Verification is public, but it only ever shows the minimum needed to trust the
document: recipient name, credential/role, issuing body, issue date,
certificate ID, and status. Personal details like email addresses are stored
for the issuer's own records and are **never** returned by the public
verification check.

---

## Live demo

**Try VMT Verification:** https://vmt-verification.amplify.app

You do not need an AWS account to access or try the hosted demo.

## Try it (no AWS account needed)

The app runs out of the box in a local demo mode. You only need Python 3.10+
and a modern browser.

**1. Start the backend** (the "signing office"):

```bash
cd backend
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
uvicorn app:app --reload --port 8000
```

**2. Open the frontend** (in a second terminal):

```bash
cd frontend
python3 -m http.server 5500
```

Then visit **http://localhost:5500**.

**3. Take the 1-minute tour:**

1. **Issuer Studio → Load sample → Sign & issue certificate.** Watch the
   certificate appear with a QR code and an ID like `CERT-8F3K29A1`.
2. Click **Verify now ↗** — the Verifier Portal confirms it is
   **VERIFIED & ACTIVE**. Expand *Cryptographic Proof* to see the fingerprint
   and signature check behind the verdict.
3. In **Test Tamper Detection**, click **Mutate claim**, then
   **Verify modified claim**. Changing a single word flips the verdict to
   **INVALID / TAMPERED** — that's the fingerprint doing its job. (The real
   certificate is untouched; this only tests a copy.)
4. Try **Batch CSV upload**: paste rows (or use the sample template) to issue
   many certificates at once.
5. Click **Revoke** on an issued certificate, then verify it again — it now
   reads **REVOKED / WITHDRAWN** with the date it was withdrawn.
6. Try a made-up ID such as `CERT-DEADBEEF` to see the **NOT_FOUND** result.

> **Tip:** QR codes point to whatever address you opened the page from. Open
> the frontend via your computer's LAN address (e.g.
> `http://192.168.1.5:5500`) and a phone on the same Wi-Fi can scan the QR
> and verify for real.
>
> **Demo mode:** if the backend isn't reachable, the page automatically falls
> back to a local simulation (see the badge in the top-right corner; click it
> to toggle). Demo certificates don't survive a backend restart — that's
> expected locally, and exactly what AWS mode fixes.

---

## How it works, in plain terms

```
Issuer ──► Backend ──► fingerprint (SHA-256) ──► signed in AWS KMS ──► stored in DynamoDB
Certificate with QR code + Verify link ──────────────────────────────► Verifier clicks/scans
Verifier ──► Backend recomputes fingerprint + checks signature ──► VERIFIED / REVOKED / INVALID
```

- **Fingerprint (SHA-256):** a fixed-length summary of the certificate's
  contents. Identical contents always produce the identical fingerprint; any
  alteration produces a completely different one.
- **Signature (AWS KMS, ECDSA P-256):** the fingerprint is signed with a
  private key that never leaves AWS's hardware security service. Verification
  checks the signature against the public side of that key — proving *who*
  issued it, not just *what* it says.
- **Record store (DynamoDB):** keeps each certificate, its status
  (`ACTIVE`/`REVOKED`), and its proof, keyed by certificate ID.
- **Local fallback:** with no AWS configured, the same flow runs with an
  in-memory signing key and store, so anyone can try the demo instantly.

## Features

- Issue single certificates or whole batches from a CSV file
  (`recipient_name, role_or_event, issuer, issue_date`, optional `email`)
- Live certificate preview as you type, with QR code and verification link
- Downloadable certificate, copy-link / copy-ID actions
- One-click revocation with a public withdrawal timestamp
- Public verifier with clear verdicts, a collapsible *Cryptographic Proof*
  drawer, and a built-in tamper-detection tester
- Works on desktop and mobile browsers

## Project structure

```
backend/
  app.py            HTTP API: issue, verify, tamper-check, revoke
  crypto_service.py Fingerprinting + AWS KMS signing (local fallback included)
  db_service.py     DynamoDB storage (in-memory fallback included)
  models.py         Request/response shapes for the API
  test_app.py       Backend tests
frontend/
  index.html        Issuer Studio + Verifier Portal (HTML/CSS/vanilla JS)
```

## API at a glance

| Endpoint | What it does |
|---|---|
| `GET /health` | Is the backend up, and in AWS or local mode? |
| `POST /api/certificates/issue` | Issue + sign one certificate → `201` |
| `POST /api/certificates/issue-batch` | Issue + sign up to 100 at once |
| `GET /api/verify?id=CERT-…` | Public check → `VERIFIED` / `REVOKED` / `INVALID` |
| `POST /api/verify/check` | Check a (possibly edited) claim — powers the tamper tester |
| `POST /api/certificates/{id}/revoke` | Withdraw a certificate |

Public verification responses contain only display fields — never email or
other private data (this is covered by automated tests).

```bash
# Quick smoke test against a running backend
B=http://localhost:8000
curl -s -X POST $B/api/certificates/issue -H 'Content-Type: application/json' \
  -d '{"recipient_name":"Asha Nair","role_or_event":"1st Place — AWS Cloud Track","issuer":"Computer Science Society","issue_date":"2026-12-13","email":"asha@example.edu"}'
# → { "cert_id": "CERT-…", "status": "ACTIVE", "verify_url": "…/?id=CERT-…", … }
curl -s "$B/api/verify?id=CERT-XXXXXXXX"   # → verdict: VERIFIED (and no email)
```

Run the backend tests any time with:

```bash
cd backend && python -m unittest test_app -v
```

---

## Going live with AWS (optional)

For real, persistent certificates, point the backend at AWS instead of the
local demo mode:

```bash
export AWS_REGION=us-east-1

# 1. Create the signing key (asymmetric, made for sign + verify), then alias it
aws kms create-key --key-usage SIGN_VERIFY --key-spec ECC_NIST_P256 \
  --description "Real Paper certificate signing"
aws kms create-alias --alias-name alias/real-paper-signing-key --target-key-id KEY_ID_FROM_STEP_1

# 2. Create the certificate table (partition key: cert_id)
aws dynamodb create-table --table-name real-paper-certificates \
  --attribute-definitions AttributeName=cert_id,AttributeType=S \
  --key-schema AttributeName=cert_id,KeyType=HASH --billing-mode PAY_PER_REQUEST

# 3. Configure backend/.env (see backend/.env.example), set DEMO_FALLBACK=false, restart
```

In AWS mode the signing key lives in KMS (signatures stay valid across
restarts and machines) and records persist in DynamoDB. A production
deployment would additionally gate the issue/revoke endpoints behind
authenticated, trusted issuers.

## Tech stack

Python + FastAPI · AWS KMS (ECC_NIST_P256 / ECDSA_SHA_256) · DynamoDB ·
HTML/CSS/vanilla JavaScript · QRCode.js

---

*Built for Track 4: Real Paper — making event certificates and letters
quick to issue and impossible to quietly fake.*


## Third-party libraries, frameworks, and assets

The project uses the following external dependencies and hosted assets:

### Backend

- **FastAPI** — HTTP API framework.
- **Uvicorn** — ASGI server used to run the API.
- **boto3** — AWS SDK for Python, used for KMS and DynamoDB integration.
- **Pydantic** — request and response data validation (also used by FastAPI).
- **python-dotenv** — loads local environment configuration from a .env file.
- **cryptography** — local/demo ECDSA signing and verification.

Exact Python package names are listed in [backend/requirements.txt](backend/requirements.txt).

### Frontend

- **HTML5, CSS3, and vanilla JavaScript** — frontend implementation; no frontend framework is used.
- **QRCode.js** — QR-code generation, loaded from a CDN in the browser.
- **Google Fonts** — externally hosted typography.

No third-party application template or starter template is intentionally used. If any team member added another template, library, asset, or service during the event, add it here before submission.

## AI-tool usage disclosure

**ChatGPT (OpenAI)** was used as an AI assistant during project preparation for technical troubleshooting, reviewing implementation/configuration, and improving project documentation. AI assistance did not replace the team's responsibility for the submitted implementation. Team members should review the source code, understand the architecture and dependencies, and be prepared to explain the parts they contributed and the overall certificate-issuance and verification flow.

If any other AI tools were used by any team member (including code-generation tools, IDE assistants, or image-generation tools), list each tool and its purpose here before final submission. Do not claim that every member has reviewed or can explain the code unless the team has actually confirmed this.

## Security and repository hygiene

- Real credentials and local configuration belong in environment variables or an untracked backend/.env file.
- backend/.env.example contains placeholders only and is safe to copy as a starting point.
- Never commit AWS access keys, secret keys, session tokens, passwords, private keys, or populated .env files.
- If a credential is ever committed, deleting the file is not sufficient: revoke/rotate the credential and remove the secret from Git history where appropriate.
- The repository's .gitignore excludes environment files and common local credential files.