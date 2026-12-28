# trustnotch-mcp

[![trustnotch/trustnotch-mcp MCP server](https://glama.ai/mcp/servers/trustnotch/trustnotch-mcp/badges/score.svg)](https://glama.ai/mcp/servers/trustnotch/trustnotch-mcp)

MCP server for [TrustNotch](https://trustnotch.com) — tamper-evident audit logs for AI agents.

<!-- mcp-name: com.trustnotch/trustnotch-mcp -->

A local (stdio) Model Context Protocol server that exposes the TrustNotch API as tools an
MCP client (Claude Desktop, etc.) can call: submit a log entry, fetch one, fetch its proof
bundle, and verify a proof offline — the server it talks to is never trusted to vouch
for its own logs.

## Get an API key

- **In a browser:** sign up at https://app.trustnotch.com/signup, verify your email,
  then create a key in the API keys panel on your dashboard. The free tier needs no card.
- **From an agent:** an agent can provision its own free-tier account and key over the
  TrustNotch API. See the quickstart: https://trustnotch.com/docs/

## Install

```bash
uvx trustnotch-mcp
```

or `pip install trustnotch-mcp`.

## Configure

Set these in your MCP client's server config (env):

- `TRUSTNOTCH_API_KEY` (required) — your `tn_live_...` / `tn_test_...` API key.
- `TRUSTNOTCH_API_URL` (optional) — defaults to `https://api.trustnotch.com`.
- `TRUSTNOTCH_PUBKEYS_PATH` (optional) — pin a local public-key file for stronger verification independence.

Example for Claude Desktop (`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "trustnotch": {
      "command": "uvx",
      "args": ["trustnotch-mcp"],
      "env": { "TRUSTNOTCH_API_KEY": "tn_live_..." }
    }
  }
}
```

## Tools

- `submit_log` — record a tamper-evident log entry (a JSON payload, or a pre-computed SHA-256 for zero-PII mode).
- `get_log` — fetch a previously submitted entry by id.
- `get_proof` — fetch the proof bundle (signed receipt + Merkle inclusion proof + OpenTimestamps Bitcoin anchor).
- `verify_proof` — verify a bundle locally, offline.
- `verify_log` — fetch + verify in one step.

## What offline verification covers

`verify_proof` and `verify_log` run on your machine. They check the signed receipt, the
Merkle inclusion proof and the structure of the OpenTimestamps anchor, without asking
TrustNotch whether a record is genuine. Confirming that the anchor's block is in the
Bitcoin chain needs a block header from a source you choose; the verifier does not do
that step by itself. Unless you pin keys with `TRUSTNOTCH_PUBKEYS_PATH`, the public keys
come from TrustNotch's `/v1/keys` endpoint.
More: https://trustnotch.com/how-verification-works/

## Links

- Quickstart: https://trustnotch.com/docs/
- Pricing: https://trustnotch.com/pricing/
- Standalone verifier CLI: https://pypi.org/project/trustnotch/
- Glama listing: https://glama.ai/mcp/servers/trustnotch/trustnotch-mcp

## Source

https://github.com/trustnotch/trustnotch-mcp is a read-only mirror, updated with each
release. Issues are welcome there; pull requests cannot be merged into it directly.

## License

Apache-2.0
