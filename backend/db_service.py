"""Certificate record storage: DynamoDB (primary) or in-memory (fallback).

Records keyed by `cert_id` (DynamoDB partition key, type S). In-memory
records are plain dicts with the same shape DynamoDB items have, so the
app layer never cares which store is behind it. Internal-only fields
(e.g. `recipient_email`) live in the record but are stripped before any
public response is built (see app.py).
"""

from __future__ import annotations

import os
from typing import Optional

from crypto_service import demo_fallback_requested


def dynamodb_configured() -> bool:
    return bool(os.getenv("DYNAMODB_TABLE", "").strip()) and not demo_fallback_requested()


class InMemoryDBService:
    is_aws = False

    def __init__(self) -> None:
        self._items: dict[str, dict] = {}

    def put(self, item: dict) -> None:
        self._items[item["cert_id"]] = dict(item)

    def get(self, cert_id: str) -> Optional[dict]:
        item = self._items.get(cert_id)
        return dict(item) if item is not None else None

    def revoke(self, cert_id: str, revoked_at: str) -> bool:
        item = self._items.get(cert_id)
        if item is None:
            return False
        item["status"] = "REVOKED"
        item["revoked_at"] = revoked_at
        return True


class DynamoDBService:
    is_aws = True

    def __init__(self) -> None:
        self.table_name = os.environ["DYNAMODB_TABLE"].strip()
        self._table = None  # lazy: don't require boto3/creds in fallback mode

    @property
    def table(self):
        if self._table is None:
            import boto3

            region = os.getenv("AWS_REGION") or os.getenv("AWS_DEFAULT_REGION") or None
            self._table = boto3.resource("dynamodb", region_name=region).Table(
                self.table_name
            )
        return self._table

    def put(self, item: dict) -> None:
        self.table.put_item(Item=item)

    def get(self, cert_id: str) -> Optional[dict]:
        resp = self.table.get_item(Key={"cert_id": cert_id})
        item = resp.get("Item")
        return dict(item) if item is not None else None

    def revoke(self, cert_id: str, revoked_at: str) -> bool:
        from botocore.exceptions import ClientError

        try:
            self.table.update_item(
                Key={"cert_id": cert_id},
                UpdateExpression="SET #s = :revoked, revoked_at = :at",
                ConditionExpression="attribute_exists(cert_id)",
                ExpressionAttributeNames={"#s": "status"},  # STATUS is reserved-ish; alias it
                ExpressionAttributeValues={
                    ":revoked": "REVOKED",
                    ":at": revoked_at,
                },
            )
            return True
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
                return False
            raise


def get_db_service():
    if dynamodb_configured():
        return DynamoDBService()
    return InMemoryDBService()
