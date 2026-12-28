"""Tests for the TrustNotch MCP client (mcp_server.TrustNotchClient).

Mock the httpx transport so no network is touched, and assert each method hits the
right endpoint, returns the API JSON on success, and turns expected HTTP conditions
(auth, not found, not-yet-batched, rate limit, over-limit, network failure) into
structured ``{"error", "status"}`` results. The tool-definition test at the end also builds the
FastMCP server, so it needs the `mcp` SDK.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx

from trustnotch_mcp.server import (
    TrustNotchClient,
    build_server,
    verify_bundle,
    verify_log_proof,
)


def _make_client(handler: Any) -> TrustNotchClient:
    return TrustNotchClient(
        "https://api.test", "tn_live_dummy", transport=httpx.MockTransport(handler)
    )


def _json(status: int, body: dict[str, Any]) -> httpx.Response:
    return httpx.Response(status, json=body)


# --- submit_log ---


async def test_submit_log_payload_success() -> None:
    seen: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["method"] = request.method
        seen["path"] = request.url.path
        seen["auth"] = request.headers.get("authorization")
        return _json(
            201,
            {
                "id": "019e1364-cc9a-75e1-8516-47523fad3eb8",
                "content_hash": "a" * 64,
                "created_at": "2026-05-20T12:00:00.000000Z",
                "receipt_signature": "b" * 88,
                "receipt_key_id": 1,
            },
        )

    client = _make_client(handler)
    try:
        result = await client.submit_log(payload={"event": "login"})
    finally:
        await client.aclose()

    assert seen == {
        "method": "POST",
        "path": "/v1/logs",
        "auth": "Bearer tn_live_dummy",
    }
    assert result["id"] == "019e1364-cc9a-75e1-8516-47523fad3eb8"
    assert result["receipt_key_id"] == 1
    assert "error" not in result


async def test_submit_log_content_hash_success() -> None:
    captured: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        import json

        captured["body"] = json.loads(request.content)
        return _json(201, {"id": "x", "content_hash": "c" * 64, "receipt_key_id": 1})

    client = _make_client(handler)
    try:
        result = await client.submit_log(content_hash="c" * 64)
    finally:
        await client.aclose()

    assert captured["body"] == {"content_hash": "c" * 64}
    assert result["content_hash"] == "c" * 64


async def test_submit_log_neither_is_client_side_error() -> None:
    called = False

    def handler(request: httpx.Request) -> httpx.Response:  # pragma: no cover
        nonlocal called
        called = True
        return _json(201, {})

    client = _make_client(handler)
    try:
        result = await client.submit_log()
    finally:
        await client.aclose()

    assert called is False  # no HTTP request made
    assert "exactly one" in result["error"]
    assert result["status"] is None


async def test_submit_log_both_is_client_side_error() -> None:
    client = _make_client(lambda r: _json(201, {}))
    try:
        result = await client.submit_log(payload={"a": 1}, content_hash="d" * 64)
    finally:
        await client.aclose()
    assert "exactly one" in result["error"]
    assert result["status"] is None


async def test_submit_log_over_limit_returns_402() -> None:
    client = _make_client(lambda r: _json(402, {"detail": "Monthly limit reached"}))
    try:
        result = await client.submit_log(payload={"a": 1})
    finally:
        await client.aclose()
    assert result["status"] == 402
    assert "limit" in result["error"].lower()


# --- get_log ---


async def test_get_log_success() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/v1/logs/abc"
        return _json(200, {"id": "abc", "content_hash": "e" * 64, "payload": {"k": "v"}})

    client = _make_client(handler)
    try:
        result = await client.get_log("abc")
    finally:
        await client.aclose()
    assert result["id"] == "abc"
    assert result["payload"] == {"k": "v"}


async def test_get_log_not_found_returns_404() -> None:
    client = _make_client(lambda r: _json(404, {"detail": "Log entry not found"}))
    try:
        result = await client.get_log("missing")
    finally:
        await client.aclose()
    assert result["status"] == 404
    assert "not found" in result["error"].lower()


# --- get_proof ---


async def test_get_proof_success() -> None:
    bundle = {
        "version": {"proof_format": 1, "leaf_format": 1},
        "entry": {"id": "abc"},
        "inclusion": {"leaf_index": 0, "tree_size": 1},
    }

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/v1/logs/abc/proof"
        return _json(200, bundle)

    client = _make_client(handler)
    try:
        result = await client.get_proof("abc")
    finally:
        await client.aclose()
    assert result["version"] == {"proof_format": 1, "leaf_format": 1}


async def test_get_proof_unbatched_returns_409() -> None:
    client = _make_client(
        lambda r: _json(409, {"detail": "proof not available yet: entry not batched"})
    )
    try:
        result = await client.get_proof("fresh")
    finally:
        await client.aclose()
    assert result["status"] == 409
    assert "not batched" in result["error"].lower() or "not available" in result["error"].lower()


async def test_get_proof_not_found_returns_404() -> None:
    client = _make_client(lambda r: _json(404, {"detail": "Log entry not found"}))
    try:
        result = await client.get_proof("nope")
    finally:
        await client.aclose()
    assert result["status"] == 404


# --- shared error handling ---


async def test_auth_failure_returns_401_message() -> None:
    client = _make_client(lambda r: _json(401, {"detail": "Invalid or missing API key"}))
    try:
        result = await client.get_log("abc")
    finally:
        await client.aclose()
    assert result["status"] == 401
    assert "TRUSTNOTCH_API_KEY" in result["error"]


async def test_network_error_is_structured() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    client = _make_client(handler)
    try:
        result = await client.get_log("abc")
    finally:
        await client.aclose()
    assert result["status"] is None
    assert "request failed" in result["error"].lower()


# --- local verify tools (verify_proof / verify_log) ---

_FIXTURES = Path(__file__).parent / "fixtures"


def _real_bundle() -> dict[str, Any]:
    """A valid pending-anchor proof bundle, loaded fresh so callers may mutate it."""
    fixture = json.loads((_FIXTURES / "multi_interior.json").read_text())
    bundle: dict[str, Any] = fixture["bundle"]
    return bundle


def _key_directory() -> dict[str, Any]:
    """The fixture key directory whose key the bundle receipt verifies against."""
    directory: dict[str, Any] = json.loads((_FIXTURES / "pubkeys.fixture.json").read_text())
    return directory


async def test_verify_proof_keys_from_api() -> None:
    """verify_proof fetches /v1/keys and passes receipt + inclusion (pending anchor)."""
    bundle = _real_bundle()

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/v1/keys"
        return _json(200, _key_directory())

    client = _make_client(handler)
    try:
        result = await verify_bundle(client, bundle, None)
    finally:
        await client.aclose()

    assert result["receipt"] == "pass"
    assert result["inclusion"] == "pass"
    assert result["anchor_structural"] == "na"
    assert result["trusted_keys_source"] == "api"
    assert "warning" not in result


async def test_verify_proof_keys_from_pinned_file(tmp_path: Path) -> None:
    """A pinned TRUSTNOTCH_PUBKEYS_PATH file is used instead of the API."""
    bundle = _real_bundle()
    keyfile = tmp_path / "pubkeys.json"
    keyfile.write_text(json.dumps(_key_directory()))

    called = False

    def handler(request: httpx.Request) -> httpx.Response:  # pragma: no cover
        nonlocal called
        called = True
        return _json(200, {})

    client = _make_client(handler)
    try:
        result = await verify_bundle(client, bundle, str(keyfile))
    finally:
        await client.aclose()

    assert called is False  # no /v1/keys fetch when pinned
    assert result["receipt"] == "pass"
    assert result["trusted_keys_source"] == f"pinned:{keyfile}"


async def test_verify_proof_degrades_when_keys_unavailable() -> None:
    """If /v1/keys can't be fetched, keyless tiers still verify; receipt -> na + warning."""
    bundle = _real_bundle()

    def handler(request: httpx.Request) -> httpx.Response:
        return _json(503, {"detail": "down"})

    client = _make_client(handler)
    try:
        result = await verify_bundle(client, bundle, None)
    finally:
        await client.aclose()

    assert result["inclusion"] == "pass"
    assert result["receipt"] == "na"
    assert "warning" in result
    assert result["trusted_keys_source"] == "api"


async def test_verify_proof_bad_pinned_file_degrades() -> None:
    """An unreadable pinned file degrades to keyless verification with a warning."""
    bundle = _real_bundle()
    client = _make_client(lambda r: _json(200, {}))
    try:
        result = await verify_bundle(client, bundle, "/no/such/pubkeys.json")
    finally:
        await client.aclose()
    assert result["receipt"] == "na"
    assert "warning" in result
    assert result["trusted_keys_source"].startswith("pinned:")


async def test_verify_proof_malformed_bundle_returns_error() -> None:
    """A structurally invalid bundle is reported as a clean error, not a crash."""
    client = _make_client(lambda r: _json(200, _key_directory()))
    try:
        result = await verify_bundle(client, {"not": "a bundle"}, None)
    finally:
        await client.aclose()
    assert "error" in result
    assert "not a verifiable bundle" in result["error"]


async def test_verify_proof_detects_tampering() -> None:
    """Flipping a byte in the entry makes receipt + inclusion fail (not crash)."""
    bundle = _real_bundle()
    bundle["entry"]["content_hash"] = "f" * 64  # tamper

    client = _make_client(lambda r: _json(200, _key_directory()))
    try:
        result = await verify_bundle(client, bundle, None)
    finally:
        await client.aclose()
    assert result["receipt"] == "fail"
    assert result["inclusion"] == "fail"


async def test_verify_log_fetches_then_verifies() -> None:
    """verify_log: GET /v1/logs/{id}/proof, then verify; both endpoints mocked."""
    bundle = _real_bundle()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/proof"):
            return _json(200, bundle)
        if request.url.path == "/v1/keys":
            return _json(200, _key_directory())
        raise AssertionError(f"unexpected path {request.url.path}")

    client = _make_client(handler)
    try:
        result = await verify_log_proof(client, "abc", None)
    finally:
        await client.aclose()
    assert result["receipt"] == "pass"
    assert result["inclusion"] == "pass"


async def test_verify_log_passes_through_fetch_error() -> None:
    """If the proof isn't available (409), verify_log returns that error, not a verify."""
    client = _make_client(
        lambda r: _json(409, {"detail": "proof not available yet: entry not batched"})
    )
    try:
        result = await verify_log_proof(client, "fresh", None)
    finally:
        await client.aclose()
    assert result["status"] == 409
    assert "error" in result


# --- tool definitions (what an MCP client sees) ---


async def test_only_submit_log_is_not_marked_read_only() -> None:
    client = _make_client(lambda request: _json(500, {}))
    try:
        tools = await build_server(client).list_tools()
    finally:
        await client.aclose()

    read_only = {t.name: bool(t.annotations and t.annotations.readOnlyHint) for t in tools}
    assert read_only == {
        "submit_log": False,
        "get_log": True,
        "get_proof": True,
        "verify_proof": True,
        "verify_log": True,
    }
