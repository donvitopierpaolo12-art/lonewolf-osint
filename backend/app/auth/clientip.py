import ipaddress

from fastapi import Request

from app.core.config import get_settings


def get_client_ip(request: Request) -> str:
    """Resolve the client IP trusting only explicitly configured proxies.

    The immediate TCP peer is the baseline. X-Forwarded-For is consulted
    only when the peer itself is a trusted proxy, and parsed with the
    rightmost-untrusted-hop algorithm: trusted proxy hops are stripped from
    the right until the first untrusted address is found. Direct or
    untrusted clients therefore cannot forge their address, and malformed
    values fall back to the peer instead of being honoured.
    """
    peer = request.client.host if request.client else "unknown"
    trusted = set(get_settings().trusted_proxies)
    if peer not in trusted:
        return peer

    forwarded = request.headers.get("x-forwarded-for")
    if not forwarded:
        return peer

    hops = [hop.strip() for hop in forwarded.split(",") if hop.strip()]
    while hops and hops[-1] in trusted:
        hops.pop()
    if not hops:
        return peer

    candidate = hops[-1]
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return peer
