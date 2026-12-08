"""HTTP ownership challenge for web targets, hardened against SSRF.

The control plane fetches ``/.well-known/pentra-verification.txt`` from a host
the user typed in. Without care that is a server-side request forgery
primitive: the user could point it at internal services or cloud metadata and
learn whether they answer. Controls applied here:

* only http/https URLs with a hostname, no userinfo;
* the hostname is resolved once and EVERY resulting address must be public
  (``ipaddress.is_global``); loopback, private, link-local, CGNAT, reserved
  and metadata ranges are refused;
* the request connects to that validated IP (Host header and TLS SNI carry
  the hostname, so certificates are still checked), so a second DNS lookup
  cannot rebind to an internal address;
* redirects are never followed; only a direct 200 counts;
* short timeouts and a small response cap;
* errors are reported generically, never echoing the remote response.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit

import httpx

WELL_KNOWN_PATH = "/.well-known/pentra-verification.txt"
_MAX_BODY_BYTES = 16 * 1024
_TIMEOUT = httpx.Timeout(5.0)


class OwnershipCheckError(Exception):
    """The target cannot be checked; the message is safe to show the user."""


@dataclass(frozen=True)
class _Endpoint:
    hostname: str
    port: int | None  # None → scheme default


# Ports the challenge may connect to. Keeps the verifier from being used to
# probe arbitrary ports on public hosts.
ALLOWED_PORTS = frozenset({80, 443, 8080, 8443})

_HOST_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_FORBIDDEN_CHARS = re.compile(r"[\\\s\x00-\x1f\x7f]")


def _normalize_hostname(hostname: str) -> str:
    """Return a strict ASCII hostname or IP literal, or raise.

    The verifier and the scan engine must read the same host from the same
    string, so anything a resolver or browser might interpret differently
    (backslashes, whitespace, control characters, odd labels) is refused.
    """
    try:
        return str(ipaddress.ip_address(hostname))
    except ValueError:
        pass
    try:
        ascii_host = hostname.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise OwnershipCheckError("Target hostname is not valid.") from exc
    labels = ascii_host.split(".")
    if len(ascii_host) > 253 or len(labels) < 2 or not all(_HOST_LABEL.match(lbl) for lbl in labels):
        raise OwnershipCheckError("Target hostname is not valid.")
    return ascii_host


def parse_web_target(value: str) -> _Endpoint:
    raw = value.strip()
    if _FORBIDDEN_CHARS.search(raw):
        raise OwnershipCheckError("Target URL contains characters that are not allowed.")
    parts = urlsplit(raw if "://" in raw else f"https://{raw}")
    if parts.scheme not in ("http", "https"):
        raise OwnershipCheckError("Only http(s) targets can be verified automatically.")
    if parts.username or parts.password or "@" in parts.netloc:
        raise OwnershipCheckError("Target URLs must not contain credentials.")
    try:
        port = parts.port
    except ValueError as exc:
        raise OwnershipCheckError("Target URL has an invalid port.") from exc
    if port is not None and port not in ALLOWED_PORTS:
        raise OwnershipCheckError(
            f"Port {port} cannot be verified automatically; allowed ports: "
            f"{', '.join(str(p) for p in sorted(ALLOWED_PORTS))}."
        )
    hostname = (parts.hostname or "").rstrip(".")
    if not hostname:
        raise OwnershipCheckError("Target URL has no hostname.")
    return _Endpoint(hostname=_normalize_hostname(hostname), port=port)


# IPv6 ranges that embed or translate to an IPv4 address (NAT64, 6to4,
# Teredo, IPv4-compatible/-translated). Some report is_global=True even
# though they can route to internal IPv4 space, so they are refused outright.
_IPV6_TRANSLATION_NETS = tuple(
    ipaddress.ip_network(n)
    for n in (
        "64:ff9b::/96",
        "64:ff9b:1::/48",
        "2002::/16",
        "2001::/32",
        "::/96",
        "::ffff:0:0:0/96",
    )
)
_IPV6_GLOBAL_UNICAST = ipaddress.ip_network("2000::/3")


def _is_public(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return _is_public(ip.ipv4_mapped)
        if ip not in _IPV6_GLOBAL_UNICAST or any(ip in n for n in _IPV6_TRANSLATION_NETS):
            return False
    return ip.is_global and not ip.is_multicast


def resolve_public_ip(hostname: str) -> str:
    """Resolve ``hostname`` and return one address, refusing non-public ones."""
    try:
        infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError) as exc:
        raise OwnershipCheckError("Target hostname could not be resolved.") from exc
    addresses = []
    for info in infos:
        addr = info[4][0].split("%", 1)[0]  # drop any IPv6 zone id
        addresses.append(ipaddress.ip_address(addr))
    if not addresses:
        raise OwnershipCheckError("Target hostname could not be resolved.")
    if not all(_is_public(ip) for ip in addresses):
        raise OwnershipCheckError(
            "Target resolves to a private, loopback or reserved address. The hosted "
            "control plane can only verify publicly reachable targets."
        )
    return str(addresses[0])


def _fetch_contains(client: httpx.Client, scheme: str, ep: _Endpoint, ip: str, token: str) -> bool:
    default_port = 443 if scheme == "https" else 80
    port = ep.port or default_port
    ip_host = f"[{ip}]" if ":" in ip else ip
    host_header = ep.hostname if port == default_port else f"{ep.hostname}:{port}"
    extensions = {"sni_hostname": ep.hostname} if scheme == "https" else {}
    url = f"{scheme}://{ip_host}:{port}{WELL_KNOWN_PATH}"
    with client.stream("GET", url, headers={"Host": host_header}, extensions=extensions) as resp:
        if resp.status_code != 200:
            return False
        body = b""
        for chunk in resp.iter_bytes():
            body += chunk
            if len(body) >= _MAX_BODY_BYTES:
                break
    return token.encode() in body[:_MAX_BODY_BYTES]


def verify_http_ownership(value: str, token: str, *, transport: httpx.BaseTransport | None = None) -> bool:
    """Return True if ``token`` is served at the well-known path on ``value``.

    Raises OwnershipCheckError when the target is not eligible for an
    automated check (bad URL, private address). ``transport`` is for tests.
    """
    if not token:
        return False
    ep = parse_web_target(value)
    ip = resolve_public_ip(ep.hostname)
    with httpx.Client(follow_redirects=False, timeout=_TIMEOUT, transport=transport) as client:
        for scheme in ("https", "http"):
            try:
                if _fetch_contains(client, scheme, ep, ip, token):
                    return True
            except httpx.HTTPError:
                continue
    return False
