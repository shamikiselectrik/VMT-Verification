# Real Paper — AWS Setup Guide

For teammates getting the backend running against **real AWS** (instead of the
local demo mode). The app needs exactly **two AWS resources**:

| Resource | Used for |
|---|---|
| **AWS KMS key** (asymmetric) | Signing/verification of certificates — the private key never leaves AWS |
| **DynamoDB table** | Storing certificate records and their ACTIVE/REVOKED status |

No S3 or other services are required.

## Prerequisites

- An AWS account, and the AWS CLI installed + configured
  (`aws configure`, or `~/.aws/credentials`). Pick **one region** and use it
  everywhere below (examples use `us-east-1` — change consistently if yours differs).
- Clone the repo and install backend deps:
  `cd backend && pip install -r requirements.txt`

## Step 1 — Create the KMS signing key

```bash
export AWS_REGION=us-east-1

# Asymmetric key made for signing + verification (ECDSA P-256). Note the KeyId in the output.
aws kms create-key \
  --key-usage SIGN_VERIFY \
  --key-spec ECC_NIST_P256 \
  --description "Real Paper certificate signing"

# Give it the friendly alias the app already expects
aws kms create-alias --alias-name alias/real-paper-signing-key --target-key-id <KEY_ID_FROM_ABOVE>

# (Optional sanity check) should show KeyUsage=SIGN_VERIFY, ECC_NIST_P256, ECDSA_SHA_256
aws kms describe-key --key-id alias/real-paper-signing-key
```

## Step 2 — Create the DynamoDB table

```bash
aws dynamodb create-table \
  --table-name real-paper-certificates \
  --attribute-definitions AttributeName=cert_id,AttributeType=S \
  --key-schema AttributeName=cert_id,KeyType=HASH \
  --billing-mode PAY_PER_REQUEST

# Wait until it exists
aws dynamodb wait table-exists --table-name real-paper-certificates
```

## Step 3 — Credentials & permissions

The backend uses whatever credentials boto3 finds (env vars, `~/.aws/credentials`,
or an instance/role). For a dedicated IAM user, least-privilege permissions are:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    { "Effect": "Allow", "Action": ["kms:Sign", "kms:Verify"],
      "Resource": "<KMS_KEY_ARN>" },
    { "Effect": "Allow", "Action": ["dynamodb:PutItem", "dynamodb:GetItem", "dynamodb:UpdateItem"],
      "Resource": "<DYNAMODB_TABLE_ARN>" }
  ]
}
```

Get the real ARNs with:

```bash
aws kms describe-key --key-id alias/real-paper-signing-key --query 'KeyMetadata.Arn' --output text
aws dynamodb describe-table --table-name real-paper-certificates --query 'Table.TableArn' --output text
```

⚠️ **Never commit access keys.** `backend/.env` is gitignored — keep secrets there or in env vars only.

## Step 4 — Configure and run the backend

```bash
cd backend
cp .env.example .env
```

Edit `.env`:

```ini
DEMO_FALLBACK=false
AWS_REGION=us-east-1
KMS_KEY_ID=alias/real-paper-signing-key
KMS_SIGNING_ALGORITHM=ECDSA_SHA_256
DYNAMODB_TABLE=real-paper-certificates
FRONTEND_BASE_URL=http://localhost:5500
# Only if not using aws configure / instance roles:
# AWS_ACCESS_KEY_ID=...
# AWS_SECRET_ACCESS_KEY=...
# AWS_SESSION_TOKEN=...        # only for temporary credentials
```

Start it and check the mode (note: `/health` only reflects configuration, so
follow with the smoke test):

```bash
uvicorn app:app --reload --port 8000
curl http://localhost:8000/health        # expect {"ok":true,"mode":"aws"}
```

## Step 5 — Smoke test (issue → verify → tamper → revoke)

```bash
B=http://localhost:8000
curl -s -X POST $B/api/certificates/issue -H 'Content-Type: application/json' \
  -d '{"recipient_name":"Asha Nair","role_or_event":"1st Place — AWS Cloud Track","issuer":"Computer Science Society","issue_date":"2026-12-13","email":"asha@example.edu"}' \
  | tee /tmp/issued.json     # expect: cert_id, verify_url, crypto_proof.signature (non-empty)
ID=$(python3 -c "import json;print(json.load(open('/tmp/issued.json'))['cert_id'])")

curl -s "$B/api/verify?id=$ID"                       # VERIFIED / ACTIVE, signature_valid: true, NO email in response
curl -s -X POST $B/api/certificates/$ID/revoke       # REVOKED + revoked_at
curl -s "$B/api/verify?id=$ID"                       # REVOKED

# Prove persistence: restart the backend, the revoked cert should still verify as REVOKED
aws dynamodb get-item --table-name real-paper-certificates --key '{"cert_id":{"S":"'$ID'"}}'
```

Frontend is unchanged: `cd frontend && python3 -m http.server 5500`, open
http://localhost:5500 — the badge should read **BACKEND: LIVE**, and issued
certificates now persist in DynamoDB and stay verifiable across restarts.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| `mode` is `local-fallback` | `DEMO_FALLBACK=true`, or `KMS_KEY_ID`/`DYNAMODB_TABLE` empty — both must be set (and fallback off) for `"aws"` |
| `AccessDenied` / 403 from AWS | IAM policy missing `kms:Sign`/`kms:Verify` or the DynamoDB actions on the right ARNs |
| `NotFoundException` (KMS) | Alias/key created in a **different region** than `AWS_REGION` |
| `InvalidSigningAlgorithm` / key-spec errors | Key must be `SIGN_VERIFY` + `ECC_NIST_P256` with algorithm `ECDSA_SHA_256` (Step 1) |
| `ResourceNotFoundException` (DynamoDB) | Table name typo, or table in another region |
| Issue works, verify says invalid after restart | You're mixing modes — certs signed with the local ephemeral key can't verify once you switch to KMS (or vice versa). Re-issue in the new mode. |

## Cost notes

Hackathon-demo scale is cheap: the KMS key is ~$1/month plus per-request fees,
and DynamoDB on-demand charges per read/write — a handful of certificates
costs effectively nothing. Delete the key/table when done if you're not
keeping the demo.
