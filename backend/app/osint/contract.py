"""M2.0 OSINT connector framework.

One standardized contract for all providers: identity, schemas, rate
limits, timeouts, retries, error taxonomy, provenance. External source
content is untrusted data, never instructions. Connectors call only
allowlisted official API hosts with forced timeouts and response-size
limits; redirects are never followed (SSRF guard).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal

ErrorKind = Literal[
    "TRANSIENT", "QUOTA", "AUTH", "INVALID_INPUT", "FORBIDDEN", "PROVIDER_ERROR", "BLOCKED"
]


class ConnectorError(Exception):
    """Classified connector failure (never exposes credentials)."""

    def __init__(self, kind: ErrorKind, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.kind = kind
        self.status = status


@dataclass(frozen=True)
class ConnectorMeta:
    id: str
    provider: str
    version: str
    capabilities: tuple[str, ...]
    allowed_hosts: tuple[str, ...]
    timeout_s: float = 15.0
    max_response_bytes: int = 2_000_000
    max_retries: int = 2
    auth: str = "none"


@dataclass
class Provenance:
    """Mandatory provenance attached to every collected record."""

    connector_id: str
    provider: str
    source_url: str
    retrieved_at: datetime
    method: str
    query_ref: str
    provider_ids: dict[str, Any] = field(default_factory=dict)
    data_class: str = "public"


@dataclass
class CollectionResult:
    normalized: list[dict[str, Any]]
    provenance: Provenance
    page_info: dict[str, Any] = field(default_factory=dict)


def classify_status(status: int) -> ErrorKind:
    if status == 401 or status == 403:
        return "AUTH" if status == 401 else "FORBIDDEN"
    if status == 429:
        return "QUOTA"
    if 500 <= status < 600:
        return "PROVIDER_ERROR"
    if status == 400 or status == 422:
        return "INVALID_INPUT"
    return "PROVIDER_ERROR"
