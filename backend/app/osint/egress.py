"""Connection-time egress enforcement for OSINT connectors.

`SafeEgressTransport` re-validates and pins the destination on EVERY
request: DNS is resolved at request time, every resolved address must be
public, and the TCP connection is made to the validated IP with the
original Host header and SNI hostname. The contacted destination therefore
cannot differ from the validated destination (no rebinding window).
"""

from __future__ import annotations

import httpx

from app.osint.contract import ConnectorError
from app.osint.ssrf import resolve_public_ip


class SafeEgressTransport(httpx.AsyncBaseTransport):
    """Validates and pins the destination per request, then delegates to
    the wrapped transport (default: standard httpx connection pool)."""

    def __init__(
        self,
        allowed_hosts: tuple[str, ...],
        inner: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.allowed_hosts = tuple(h.lower() for h in allowed_hosts)
        self._inner = inner if inner is not None else httpx.AsyncHTTPTransport(retries=0)

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        url = request.url
        host = (url.host or "").lower()
        if url.scheme != "https" or not host:
            raise ConnectorError("PROVIDER_ERROR", "Only https requests are allowed")
        if host not in self.allowed_hosts:
            raise ConnectorError(
                "FORBIDDEN", f"Host {host} is not allowlisted for this connector"
            )
        pinned_ip = resolve_public_ip(host)

        pinned_url = url.copy_with(host=pinned_ip)
        headers = request.headers.copy()
        headers["host"] = url.netloc.decode("ascii")
        pinned_request = httpx.Request(
            request.method,
            pinned_url,
            headers=headers,
            extensions={**request.extensions, "sni_hostname": host},
        )
        return await self._inner.handle_async_request(pinned_request)
