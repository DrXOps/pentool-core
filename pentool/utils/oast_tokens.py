"""Canonical OAST capture-token path regex shared by core, PRO and MCP.

The collaborator capture URL embeds a secret token in the path segment
``/oast/c/<token>``.  It must never leak into findings, reports, DB rows or
MCP tool output, so every redaction path imports this one pattern instead of
carrying its own copy.
"""

from __future__ import annotations

import re

# Capture path segment: /oast/c/<token>. The token is a secret and must never be
# persisted into Findings/reports/DB rows; only OOBHelper/token_store keep it.
OAST_CAPTURE_PATH_RE = re.compile(r"(?i)(/oast/c/)([^/\s?#\"'&<>]+)")
