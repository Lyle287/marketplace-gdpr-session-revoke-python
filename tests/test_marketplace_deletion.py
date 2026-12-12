import json

from src.marketplace_deletion import (
    DeletionRequest,
    InfraiClient,
    process_deletion,
    verify_webhook_signature,
)


def test_deletion_revokes_sessions_and_account_key_before_local_receipt() -> None:
    calls = []

    def transport(request):
        calls.append((request.method, request.full_url, json.loads(request.data) if request.data else None))
        return 200, {"ok": True, "data": {}, "error": None, "metadata": {}}, {}

    client = InfraiClient(api_key="test-key", transport=transport)
    receipt = process_deletion(
        client,
        DeletionRequest(user_id="seller-42", session_ids=("s1", "s2"), key_id="k-temp"),
    )

    assert receipt.state == "deleted"
    assert receipt.revoked_sessions == ("s1", "s2")
    assert [(method, url.rsplit("/", 1)[-1]) for method, url, _ in calls] == [
        ("POST", "s1"),
        ("POST", "s2"),
        ("DELETE", "k-temp"),
    ]
    assert calls[0][2] == {"session_id": "s1"}
    assert verify_webhook_signature(b"order-91", "", "secret") is False
