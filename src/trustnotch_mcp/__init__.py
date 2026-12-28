"""TrustNotch MCP server — tamper-evident audit logs for AI agents, over MCP.

A local (stdio) Model Context Protocol server exposing the TrustNotch API as tools an
MCP client can call: submit a log entry, fetch one, fetch its proof bundle, and verify
a proof offline. Implementation in ``server.py``; launch via the ``trustnotch-mcp`` script.
"""

from trustnotch_mcp.server import (
    TrustNotchClient,
    build_server,
    main,
    verify_bundle,
    verify_log_proof,
)

__all__ = [
    "TrustNotchClient",
    "build_server",
    "main",
    "verify_bundle",
    "verify_log_proof",
]
