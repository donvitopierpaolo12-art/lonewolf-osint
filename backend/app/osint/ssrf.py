"""SSRF/egress guard shared by every connector."""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlsplit

from app.osint.contract import ConnectorError


def validate_url(url: str, allowed_hosts: tuple[str, ...]) -> None:
    """Reject URLs that are not exact-https to an allowlisted host, and
    hosts that resolve to private/loopback/link-local addresses."""
    try:
        parts = urlsplit(url)
    except ValueError as exc:
        raise ConnectorError("PROVIDER_ERROR", "Malformed URL") from exc
    if parts.scheme != "https" or not parts.hostname:
        raise ConnectorError("PROVIDER_ERROR", "Only https URLs are allowed")
    host = parts.hostname.lower()
    if host not in allowed_hosts:
        raise ConnectorError("FORBIDDEN", f"Host {host} is not allowlisted for this connector")
    try:
        infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
    except OSError as exc:
        raise ConnectorError("TRANSIENT", "DNS resolution failed") from exc
    for info in infos:
        addr = info[4][0]
        ip = ipaddress.ip_address(addr)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            raise ConnectorError("FORBIDDEN", "Resolved address is not a public endpoint")
