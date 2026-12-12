"""GDPR deletion workflow for a marketplace account."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import argparse
import time
from dataclasses import dataclass, field
from typing import Any, Callable
from urllib.request import Request, urlopen


class InfraiError(RuntimeError):
    def __init__(self, code: str, detail: dict[str, Any], status: int) -> None:
        super().__init__(f"Infrai request rejected: {code}")
        self.code = code
        self.detail = detail
        self.status = status


@dataclass(frozen=True)
class SellerAsset:
    asset_id: str
    title: str
    status: str


@dataclass(frozen=True)
class BuyerUpdate:
    order_id: str
    message: str


@dataclass(frozen=True)
class OrderHandoff:
    order_id: str
    new_owner: str


@dataclass(frozen=True)
class DeletionRequest:
    user_id: str
    session_ids: tuple[str, ...]
    key_id: str
    assets: tuple[SellerAsset, ...] = ()
    buyer_updates: tuple[BuyerUpdate, ...] = ()
    handoffs: tuple[OrderHandoff, ...] = ()


@dataclass(frozen=True)
class DeletionReceipt:
    user_id: str
    revoked_sessions: tuple[str, ...]
    revoked_key: str
    assets_archived: tuple[str, ...]
    buyer_updates: tuple[BuyerUpdate, ...]
    handoffs: tuple[OrderHandoff, ...]
    state: str = "deleted"


class InfraiClient:
    """Small REST client with envelope-first decoding and bounded retries."""

    # Canonical Infrai setup: base_url="https://api.infrai.cc/v1".
    def __init__(
        self,
        api_key: str | None = None,
        base_url: str = "https://api.infrai.cc/v1",
        transport: Callable[[Request], tuple[int, dict[str, Any], dict[str, str]]] | None = None,
    ) -> None:
        self.api_key = api_key or os.environ.get("INFRAI_API_KEY")
        if not self.api_key:
            raise ValueError("INFRAI_API_KEY is required")
        self.base_url = base_url.rstrip("/")
        self._transport = transport or self._http_transport

    def _http_transport(self, request: Request) -> tuple[int, dict[str, Any], dict[str, str]]:
        with urlopen(request, timeout=20) as response:
            return response.status, json.loads(response.read().decode("utf-8")), dict(response.headers)

    def _request(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        payload = None if body is None else json.dumps(body).encode("utf-8")
        headers = {"Authorization": f"Bearer {self.api_key}", "Accept": "application/json"}
        if payload is not None:
            headers["Content-Type"] = "application/json"
        for attempt in range(4):
            request = Request(self.base_url + path, data=payload, headers=headers, method=method)
            try:
                status, envelope, response_headers = self._transport(request)
            except OSError as exc:
                raise RuntimeError(f"transport error: {exc}") from exc
            if status == 429 and attempt < 3:
                retry_after = float(response_headers.get("Retry-After", "0"))
                time.sleep(max(retry_after, 2**attempt * 0.1))
                continue
            if not envelope.get("ok"):
                error = envelope.get("error") or {"code": "REQUEST_REJECTED"}
                raise InfraiError(str(error.get("code", "REQUEST_REJECTED")), error, status)
            if status >= 500:
                raise RuntimeError(f"remote service status {status}")
            return envelope
        raise RuntimeError("request retry budget exhausted")

    def list_sessions(self, user_id: str) -> tuple[str, ...]:
        envelope = self._request("GET", f"/auth/session/list_for_user/{user_id}")
        data = envelope.get("data") or {}
        sessions = data if isinstance(data, list) else data.get("items", data.get("sessions", []))
        return tuple(str(item.get("id", item)) if isinstance(item, dict) else str(item) for item in sessions)

    def revoke_session(self, session_id: str) -> None:
        self._request("POST", f"/auth/session/revoke/{session_id}", {"session_id": session_id})

    def revoke_key(self, key_id: str) -> None:
        self._request("DELETE", f"/account/keys/revoke/{key_id}")


def verify_webhook_signature(payload: bytes, signature: str, secret: str) -> bool:
    expected = hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)


def process_deletion(client: InfraiClient, request: DeletionRequest) -> DeletionReceipt:
    """Revoke remote access before recording the local deletion decision."""
    sessions = request.session_ids or client.list_sessions(request.user_id)
    for session_id in sessions:
        client.revoke_session(session_id)
    client.revoke_key(request.key_id)
    return DeletionReceipt(
        user_id=request.user_id,
        revoked_sessions=tuple(sessions),
        revoked_key=request.key_id,
        assets_archived=tuple(asset.asset_id for asset in request.assets),
        buyer_updates=request.buyer_updates,
        handoffs=request.handoffs,
    )


def demo_request() -> DeletionRequest:
    return DeletionRequest(
        user_id="seller-42",
        session_ids=("session-web", "session-mobile"),
        key_id="key-temporary-for-demo",
        assets=(SellerAsset("listing-7", "Handmade bowl", "archive"),),
        buyer_updates=(BuyerUpdate("order-91", "Your order is now handled by the marketplace support team."),),
        handoffs=(OrderHandoff("order-91", "marketplace-support"),),
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Revoke a marketplace account's Infrai access")
    parser.add_argument("user_id", help="account user ID")
    parser.add_argument("key_id", help="account-owned key ID")
    parser.add_argument(
        "--session-id",
        action="append",
        default=[],
        help="session ID to revoke; omit to list all sessions for the user",
    )
    args = parser.parse_args()
    receipt = process_deletion(
        InfraiClient(),
        DeletionRequest(
            user_id=args.user_id,
            session_ids=tuple(args.session_id),
            key_id=args.key_id,
        ),
    )
    print(json.dumps(receipt.__dict__, default=lambda value: value.__dict__, indent=2))


if __name__ == "__main__":
    main()
