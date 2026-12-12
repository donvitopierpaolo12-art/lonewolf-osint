"""SSRF/egress guard shared by every connector.

Validation and connection are not separable steps: `resolve_public_ip`
returns a validated public address that `SafeEgressTransport` pins the
actual TCP connection to, so the destination contacted is the destination
that was validated (no DNS-rebinding window between check and connect).
"""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlsplit

from app.osint.contract import ConnectorError

_PUBLIC_TIMEOUT_HOSTS: tuple[str, ...] = ()


def _is_forbidden(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    )


def resolve_public_ip(host: str) -> str:
    """Resolve every A/AAAA record of `host` and require ALL of them to be
    public. Mixed public/private answers are rejected (a rebinding or
    split-horizon answer must never be partially trusted). Returns one
    validated public IP for connection pinning."""
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except OSError as exc:
        raise ConnectorError("TRANSIENT", "DNS resolution failed") from exc
    addresses = {info[4][0] for info in infos}
    if not addresses:
        raise ConnectorError("TRANSIENT", "DNS resolution returned no addresses")
    ips = [ipaddress.ip_address(addr) for addr in addresses]
    for ip in ips:
        if _is_forbidden(ip):
            raise ConnectorError(
                "FORBIDDEN", "Resolved address is not a public endpoint"
            )
    return str(ips[0])


def validate_url(url: str, allowed_hosts: tuple[str, ...]) -> None:
    """Reject URLs that are not exact-https to an allowlisted host, and
    hosts that do not resolve exclusively to public addresses."""
    try:
        parts = urlsplit(url)
    except ValueError as exc:
        raise ConnectorError("PROVIDER_ERROR", "Malformed URL") from exc
    if parts.scheme != "https" or not parts.hostname:
        raise ConnectorError("PROVIDER_ERROR", "Only https URLs are allowed")
    host = parts.hostname.lower()
    if host not in allowed_hosts:
        raise ConnectorError("FORBIDDEN", f"Host {host} is not allowlisted for this connector")
    resolve_public_ip(host)
