"""Google Programmable Search JSON API connector (official API only).

Live integration requires LONEWOLF_GOOGLE_API_KEY and
LONEWOLF_GOOGLE_CSE_ID; when absent the connector raises BLOCKED and the
collection is marked failed with that classification (never fabricated).
"""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote_plus

import httpx

from app.core.config import get_settings
from app.osint.contract import (
    CollectionResult,
    ConnectorError,
    ConnectorMeta,
    Provenance,
    classify_status,
)
from app.osint.egress import SafeEgressTransport
from app.osint.ssrf import validate_url

META = ConnectorMeta(
    id="google-search",
    provider="google",
    version="1.0.0",
    capabilities=("search.web",),
    allowed_hosts=("customsearch.googleapis.com",),
    auth="api_key",
)


def _now() -> datetime:
    return datetime.now(UTC)


def norm_url(url: str) -> str:
    """Minimal canonicalization for dedup: strip fragments/tracking."""
    base = url.split("#", 1)[0]
    for marker in ("?utm_", "&utm_", "?fbclid", "&fbclid", "?gclid", "&gclid"):
        idx = base.find(marker)
        if idx != -1:
            base = base[:idx]
    return base.rstrip("/")


def dedup_hash(record: dict[str, Any]) -> str:
    return hashlib.sha256(record["url"].encode()).hexdigest()


async def search(
    query: str,
    *,
    start: int = 1,
    num: int = 10,
    client: httpx.AsyncClient | None = None,
) -> CollectionResult:
    settings = get_settings()
    if not settings.google_api_key or not settings.google_cse_id:
        raise ConnectorError("BLOCKED", "Google API credentials not configured")
    if not query.strip() or len(query) > 512:
        raise ConnectorError("INVALID_INPUT", "Invalid query")
    url = (
        "https://customsearch.googleapis.com/customsearch/v1"
        f"?cx={settings.google_cse_id}"
        f"&q={quote_plus(query)}&num={min(max(num, 1), 10)}&start={max(start, 1)}"
    )
    validate_url(url, META.allowed_hosts)
    request_headers = {"x-goog-api-key": settings.google_api_key}

    own = client is None
    c = client or httpx.AsyncClient(
        follow_redirects=False,
        timeout=META.timeout_s,
        transport=SafeEgressTransport(META.allowed_hosts),
    )
    try:
        resp = await c.get(url, headers=request_headers)
        if resp.status_code != 200:
            raise ConnectorError(
                classify_status(resp.status_code),
                f"Google API error {resp.status_code}",
                resp.status_code,
            )
        if len(resp.content) > META.max_response_bytes:
            raise ConnectorError("PROVIDER_ERROR", "Response too large")
        data: dict[str, Any] = resp.json()
    finally:
        if own:
            await c.aclose()
    items = data.get("items") or []
    normalized: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in items:
        link = str(item.get("link", ""))
        canonical = norm_url(link)
        if not canonical or canonical in seen:
            continue
        seen.add(canonical)
        normalized.append(
            {
                "url": canonical,
                "title": str(item.get("title", ""))[:512],
                "snippet": str(item.get("snippet", ""))[:1024],
                "display_link": str(item.get("displayLink", "")),
            }
        )
    provenance = Provenance(
        connector_id=META.id,
        provider=META.provider,
        source_url="https://programmablesearchengine.google.com/",
        retrieved_at=_now(),
        method="google.customsearch.v1",
        query_ref=f"q={query}&start={start}&num={num}",
        provider_ids={"total_results": data.get("searchInformation", {}).get("totalResults")},
    )
    page_info = {
        "start": start,
        "num": num,
        "next_start": start + len(normalized) if len(normalized) == num else None,
    }
    return CollectionResult(normalized, provenance, page_info)
