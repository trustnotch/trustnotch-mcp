"""TrustNotch MCP server (local, stdio).

A local Model Context Protocol server exposing TrustNotch's API as tools an MCP client
(e.g. Claude Desktop) can call: submit a log entry, fetch an entry, and fetch its proof
bundle. It runs on the user's machine and talks to the TrustNotch API over HTTPS;
nothing is deployed server-side.

Config (env, supplied by the MCP client's server config):
  TRUSTNOTCH_API_KEY   required — your tn_live_… / tn_test_… API key.
  TRUSTNOTCH_API_URL   optional — defaults to https://api.trustnotch.com.

The `mcp` SDK is an optional dependency (`trustnotch-server[mcp]`) imported lazily, so
the core API package never requires it and the module stays importable (and testable)
without it. Install with `uv sync --extra mcp` (or `pip install trustnotch-server[mcp]`)
and launch via the `trustnotch-mcp` console script.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

import httpx

from trustnotch.verify import VerifyError, load_pubkeys, verify

if TYPE_CHECKING:
    from mcp.server.fastmcp import FastMCP

DEFAULT_API_URL = "https://api.trustnotch.com"
_TIMEOUT = 30.0


class TrustNotchClient:
    """Thin async HTTP client over the TrustNotch API.

    Holds one ``httpx.AsyncClient`` for the process lifetime. Methods return the API's
    parsed JSON on success, or a structured ``{"error": ..., "status": ...}`` dict for
    expected conditions (auth failure, not found, not-yet-batched, rate limit, network
    error) so the calling model gets an actionable message instead of an exception.
    """

    def __init__(
        self,
        api_url: str,
        api_key: str,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._client = httpx.AsyncClient(
            base_url=api_url.rstrip("/"),
            headers={"Authorization": f"Bearer {api_key}"},
            timeout=_TIMEOUT,
            transport=transport,
        )

    async def aclose(self) -> None:
        """Close the underlying HTTP connection pool."""
        await self._client.aclose()

    async def submit_log(
        self,
        *,
        payload: dict[str, Any] | None = None,
        content_hash: str | None = None,
    ) -> dict[str, Any]:
        """POST /v1/logs. Exactly one of payload / content_hash must be given."""
        if (payload is None) == (content_hash is None):
            return {
                "error": "provide exactly one of 'payload' or 'content_hash'",
                "status": None,
            }
        body: dict[str, Any] = (
            {"payload": payload} if payload is not None else {"content_hash": content_hash}
        )
        return await self._request("POST", "/v1/logs", json=body)

    async def get_log(self, log_id: str) -> dict[str, Any]:
        """GET /v1/logs/{id}."""
        return await self._request("GET", f"/v1/logs/{log_id}")

    async def get_proof(self, log_id: str) -> dict[str, Any]:
        """GET /v1/logs/{id}/proof."""
        return await self._request("GET", f"/v1/logs/{log_id}/proof")

    async def fetch_key_directory(self) -> dict[str, Any]:
        """GET /v1/keys — the published public-key directory (unauthenticated)."""
        return await self._request("GET", "/v1/keys")

    async def _request(
        self,
        method: str,
        path: str,
        *,
        json: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        try:
            response = await self._client.request(method, path, json=json)
        except httpx.HTTPError as exc:
            return {"error": f"request failed: {exc.__class__.__name__}", "status": None}
        if response.is_success:
            data: dict[str, Any] = response.json()
            return data
        return {"error": _explain(response), "status": response.status_code}


def _explain(response: httpx.Response) -> str:
    """Turn an error response into a short, actionable message for the model."""
    code = response.status_code
    detail = ""
    try:
        body = response.json()
    except ValueError:
        body = None
    if isinstance(body, dict) and "detail" in body:
        detail = str(body["detail"])
    base = {
        401: "authentication failed — check TRUSTNOTCH_API_KEY",
        402: "monthly log limit reached for this account",
        404: "not found (unknown id, or not owned by this account)",
        409: "proof not available yet — entry not batched (retry within ~60s)",
        422: "invalid request",
        429: "rate limit exceeded — slow down and retry",
    }.get(code, f"request failed with status {code}")
    return f"{base}: {detail}" if detail else base


async def _resolve_trusted_keys(
    client: TrustNotchClient, pubkeys_path: str | None
) -> tuple[dict[int, bytes] | None, str, str | None]:
    """Resolve the trusted-key directory for local verification.

    Returns ``(keys, source, warning)``. If ``pubkeys_path`` is set, the pinned local
    file is used (stronger independence — keys not sourced from the server under test);
    otherwise the directory is fetched from ``GET /v1/keys``. On any failure, returns
    ``(None, source, warning)`` so the caller can still run the keyless tiers
    (inclusion + anchor) with ``receipt`` reported as NA.
    """
    if pubkeys_path:
        source = f"pinned:{pubkeys_path}"
        try:
            directory = json.loads(Path(pubkeys_path).read_text())
        except (OSError, ValueError) as exc:
            return None, source, f"pinned key file unreadable ({exc.__class__.__name__})"
    else:
        source = "api"
        directory = await client.fetch_key_directory()
        if "error" in directory:
            return None, source, f"could not fetch /v1/keys: {directory['error']}"

    try:
        return load_pubkeys(directory), source, None
    except VerifyError as exc:
        return None, source, f"invalid key directory ({exc.__class__.__name__})"


def _run_verify(
    bundle: dict[str, Any], trusted: dict[int, bytes] | None, source: str, warning: str | None
) -> dict[str, Any]:
    """Run the standalone verifier over ``bundle`` and shape the result.

    A structurally invalid bundle (VerifyError) is returned as a clean ``{error}`` dict;
    field-level corruption is reported by the verifier as ``fail`` tiers, not raised.
    """
    try:
        result = verify(bundle, trusted)
    except VerifyError as exc:
        return {"error": f"not a verifiable bundle: {exc.__class__.__name__}: {exc}"}
    out: dict[str, Any] = result.as_dict()
    out["trusted_keys_source"] = source
    if warning:
        out["warning"] = warning
    return out


async def verify_bundle(
    client: TrustNotchClient, bundle: dict[str, Any], pubkeys_path: str | None
) -> dict[str, Any]:
    """Resolve trusted keys, then verify ``bundle`` locally."""
    trusted, source, warning = await _resolve_trusted_keys(client, pubkeys_path)
    return _run_verify(bundle, trusted, source, warning)


async def verify_log_proof(
    client: TrustNotchClient, log_id: str, pubkeys_path: str | None
) -> dict[str, Any]:
    """Fetch the proof for ``log_id`` from the API, then verify it locally."""
    bundle = await client.get_proof(log_id)
    if "error" in bundle:
        return bundle  # fetch failed (404 / 409 not-batched / etc.) — nothing to verify
    return await verify_bundle(client, bundle, pubkeys_path)


def build_server(client: TrustNotchClient, *, pubkeys_path: str | None = None) -> FastMCP:
    """Create the FastMCP server with the three API-backed tools bound to ``client``.

    Tools are registered via ``server.add_tool`` rather than the ``@server.tool()``
    decorator: the decorator's type is unresolved when the optional ``mcp`` SDK isn't
    present in a given mypy environment (e.g. an isolated pre-commit hook), which would
    make the decorated functions "untyped" under strict mode. Plain typed functions +
    ``add_tool`` keep them fully type-checked everywhere. The ``mcp`` import is local so
    the module stays importable without the optional SDK.
    """
    from mcp.server.fastmcp import FastMCP
    from mcp.types import ToolAnnotations

    server = FastMCP("trustnotch")

    async def submit_log(
        payload: dict[str, Any] | None = None,
        content_hash: str | None = None,
    ) -> dict[str, Any]:
        """Submit a tamper-evident log entry to TrustNotch.

        Provide EXACTLY ONE of:
          - payload: a JSON object to record (TrustNotch canonicalizes, hashes, stores it), or
          - content_hash: a 64-char lowercase hex SHA-256 you computed locally
            (zero-PII mode — the underlying content is never sent).
        Returns the receipt: id, content_hash, created_at, receipt_signature, receipt_key_id.
        """
        return await client.submit_log(payload=payload, content_hash=content_hash)

    async def get_log(log_id: str) -> dict[str, Any]:
        """Fetch one previously submitted log entry by its id (a UUID string).

        Read-only: nothing is changed in TrustNotch. Returns id, payload, content_hash,
        created_at, erased_at, api_key_id, receipt_signature and receipt_key_id. A null
        payload means the entry is hash-only, or was erased if erased_at is set. An
        unknown id, or one owned by another account, returns an 'error' message with
        status 404. This does not verify the entry: use verify_log for that, or
        get_proof for the proof bundle.
        """
        return await client.get_log(log_id)

    async def get_proof(log_id: str) -> dict[str, Any]:
        """Fetch the tamper-evident proof bundle for a log entry (a UUID string).

        The bundle has the signed receipt, the Merkle inclusion proof, and the
        OpenTimestamps Bitcoin anchor. A just-submitted entry may not be batched yet —
        you'll get a 'not available yet' message; retry in ~60s.
        """
        return await client.get_proof(log_id)

    async def verify_proof(bundle: dict[str, Any]) -> dict[str, Any]:
        """Verify a TrustNotch proof bundle locally, offline — server not trusted.

        Pass a bundle previously returned by get_proof. Independently recomputes the
        leaf hash and Merkle root and checks three tiers: receipt (Ed25519 signature),
        inclusion (RFC 6962), and anchor_structural (the OpenTimestamps Bitcoin anchor).
        Trusted keys come from GET /v1/keys, or from a pinned local file when
        TRUSTNOTCH_PUBKEYS_PATH is set (stronger independence). 'trusted_keys_source'
        records which was used. If keys are unavailable, the keyless tiers (inclusion +
        anchor) are still checked and 'receipt' is reported as 'na' with a warning.
        """
        return await verify_bundle(client, bundle, pubkeys_path)

    async def verify_log(log_id: str) -> dict[str, Any]:
        """Fetch a log entry's proof and verify it locally in one step.

        Convenience over get_proof + verify_proof. Returns the per-tier verification
        result, or a 'not available yet' / 'not found' message if the proof can't be
        fetched (e.g. the entry isn't batched yet).
        """
        return await verify_log_proof(client, log_id, pubkeys_path)

    # submit_log is the only tool that writes; the other four only issue GET requests.
    read_only = ToolAnnotations(readOnlyHint=True)
    server.add_tool(submit_log)
    server.add_tool(get_log, annotations=read_only)
    server.add_tool(get_proof, annotations=read_only)
    server.add_tool(verify_proof, annotations=read_only)
    server.add_tool(verify_log, annotations=read_only)
    return server


def main() -> None:
    """Console entry point (``trustnotch-mcp``): run the stdio MCP server."""
    api_key = os.environ.get("TRUSTNOTCH_API_KEY")
    if not api_key:
        print("error: TRUSTNOTCH_API_KEY environment variable is required", file=sys.stderr)
        raise SystemExit(1)
    api_url = os.environ.get("TRUSTNOTCH_API_URL", DEFAULT_API_URL)
    pubkeys_path = os.environ.get("TRUSTNOTCH_PUBKEYS_PATH")
    client = TrustNotchClient(api_url, api_key)
    server = build_server(client, pubkeys_path=pubkeys_path)
    server.run()  # stdio transport (the FastMCP default)


if __name__ == "__main__":
    main()
