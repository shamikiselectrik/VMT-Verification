"""Certificate record storage: DynamoDB (primary) or in-memory (fallback).

Application records use `cert_id`, while DynamoDB uses `certificate_id`
as its partition key. The service handles this mapping internally.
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
        self._table = None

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
        db_item = dict(item)
        db_item["certificate_id"] = db_item.pop("cert_id")
        self.table.put_item(Item=db_item)

    def get(self, cert_id: str) -> Optional[dict]:
        resp = self.table.get_item(Key={"certificate_id": cert_id})
        item = resp.get("Item")

        if item is not None:
            item["cert_id"] = item.pop("certificate_id")

        return dict(item) if item is not None else None

    def revoke(self, cert_id: str, revoked_at: str) -> bool:
        from botocore.exceptions import ClientError

        try:
            self.table.update_item(
                Key={"certificate_id": cert_id},
                UpdateExpression="SET #s = :revoked, revoked_at = :at",
                ConditionExpression="attribute_exists(certificate_id)",
                ExpressionAttributeNames={"#s": "status"},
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
