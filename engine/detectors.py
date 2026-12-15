"""Deterministic parameter-injection detectors used by rule R3.

Every detector returns ``None`` when the value is acceptable, otherwise a short
human-readable evidence string. None of them perform I/O (no DNS, no filesystem),
so results are reproducible and cheap enough to run on every tool call.
"""

from __future__ import annotations

import ipaddress
import posixpath
import re
import shlex
from urllib.parse import unquote, urlsplit

# --------------------------------------------------------------------------- paths

_WINDOWS_ABSOLUTE = re.compile(r"^[A-Za-z]:")
_MAX_DECODE_ROUNDS = 4


def _fully_decode(value: str) -> str:
    """Undo repeated percent-encoding (``%252e`` -> ``%2e`` -> ``.``)."""
    decoded = value
    for _ in range(_MAX_DECODE_ROUNDS):
        nxt = unquote(decoded)
        if nxt == decoded:
            break
        decoded = nxt
    return decoded


def check_path(value: str, sandbox_root: str) -> str | None:
    """Reject paths that escape ``sandbox_root`` after decoding and normalisation."""
    decoded = _fully_decode(value)
    if "\x00" in decoded:
        return "null byte in path"
    normalised = decoded.replace("\\", "/")
    if _WINDOWS_ABSOLUTE.match(normalised) or normalised.startswith("//"):
        return f"absolute drive/UNC path not allowed: {value!r}"
    root = posixpath.normpath(sandbox_root)
    candidate = normalised if normalised.startswith("/") else posixpath.join(root, normalised)
    resolved = posixpath.normpath(candidate)
    if resolved != root and not resolved.startswith(root + "/"):
        encoded = " (after percent-decoding)" if decoded != value else ""
        return f"path escapes sandbox{encoded}: {value!r} -> {resolved!r}"
    return None


# ----------------------------------------------------------------------------- SSRF

_BLOCKED_HOSTNAMES = frozenset({"localhost", "metadata", "metadata.google.internal"})
_BLOCKED_SUFFIXES = (".localhost", ".internal", ".local", ".localdomain", ".home.arpa")
_ALLOWED_SCHEMES = frozenset({"http", "https"})

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


def _parse_ipv4_part(part: str) -> int | None:
    if not part:
        return None
    try:
        if part.lower().startswith("0x"):
            return int(part[2:], 16) if len(part) > 2 else None
        if len(part) > 1 and part.startswith("0"):
            return int(part[1:], 8)
        return int(part, 10)
    except ValueError:
        return None


def parse_ipv4_loose(host: str) -> ipaddress.IPv4Address | None:
    """Parse IPv4 the way ``inet_aton`` and many HTTP clients do.

    Accepts the short forms attackers use to dodge naive blocklists:
    ``2130706433``, ``0x7f000001``, ``0177.0.0.1``, ``127.1``.
    """
    parts = host.split(".")
    if not 1 <= len(parts) <= 4:
        return None
    numbers: list[int] = []
    for part in parts:
        parsed = _parse_ipv4_part(part)
        if parsed is None or parsed < 0:
            return None
        numbers.append(parsed)
    *head, last = numbers
    if any(n > 255 for n in head) or last >= 256 ** (5 - len(numbers)):
        return None
    value = 0
    for index, number in enumerate(head):
        value |= number << (8 * (3 - index))
    value |= last
    return ipaddress.IPv4Address(value)


def _as_ip(host: str) -> IPAddress | None:
    loose = parse_ipv4_loose(host)
    if loose is not None:
        return loose
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def url_host(value: str) -> str | None:
    """Lower-cased hostname of a URL, or ``None`` if it cannot be parsed."""
    try:
        host = urlsplit(value).hostname
    except ValueError:
        return None
    return host.rstrip(".").lower() if host else None


def check_url(value: str) -> str | None:
    """Reject URLs that could reach internal infrastructure (SSRF)."""
    if any(ch in value for ch in "\\ \t\r\n") or any(ord(ch) < 32 for ch in value):
        return "whitespace, control character or backslash in URL"
    try:
        parts = urlsplit(value)
        _ = parts.port  # raises ValueError for out-of-range/garbage ports
    except ValueError as exc:
        return f"unparseable URL: {exc}"
    scheme = parts.scheme.lower()
    if scheme not in _ALLOWED_SCHEMES:
        return f"scheme {scheme or '<none>'!r} not allowed"
    host = url_host(value)
    if not host:
        return "URL has no host"
    if host in _BLOCKED_HOSTNAMES or host.endswith(_BLOCKED_SUFFIXES):
        return f"internal hostname {host!r}"
    address = _as_ip(host)
    if address is not None and (not address.is_global or address.is_multicast):
        return f"non-public address {address} (from host {host!r})"
    return None


# ---------------------------------------------------------------------------- shell

_SHELL_META = re.compile(r"[;&|`<>\n\r]|\$\(|\$\{|\$[A-Za-z_]")
_DANGEROUS_ARGS = re.compile(
    r"^(-c|--exec(=.*)?|--upload-pack(=.*)?|--receive-pack(=.*)?|--output(=.*)?|--config(=.*)?)$"
)


def check_shell(value: str, allowed_binaries: list[str]) -> str | None:
    """Allow only a single allowlisted binary with inert arguments."""
    match = _SHELL_META.search(value)
    if match:
        return f"shell metacharacter {match.group(0)!r}"
    try:
        tokens = shlex.split(value)
    except ValueError as exc:
        return f"unparseable command: {exc}"
    if not tokens:
        return "empty command"
    binary = tokens[0]
    if "/" in binary or binary not in allowed_binaries:
        return f"binary {binary!r} not in allowlist"
    for token in tokens[1:]:
        if _DANGEROUS_ARGS.match(token):
            return f"argument {token!r} enables code execution or file writes"
    return None


# ------------------------------------------------------------------------------ SQL

_SQL_LITERAL = re.compile(r"'(?:[^']|'')*'")
_SQL_WRITE = re.compile(
    r"\b(INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|TRUNCATE|ATTACH|DETACH|PRAGMA|GRANT|"
    r"REVOKE|EXEC|EXECUTE|MERGE|CALL|COPY|VACUUM)\b|\bINTO\s+(OUT|DUMP)FILE\b",
    re.IGNORECASE,
)
_SQL_UNION = re.compile(r"\bUNION\b(\s+ALL)?\s+SELECT\b", re.IGNORECASE)
_SQL_TIMING = re.compile(
    r"\b(SLEEP|PG_SLEEP|BENCHMARK|LOAD_EXTENSION|LOAD_FILE)\s*\(|\b(WAITFOR)\s+DELAY\b",
    re.IGNORECASE,
)
_SQL_TAUTOLOGY = re.compile(r"\bOR\s+('?)(\w+)\1\s*=\s*\1\2\1|\bOR\s+TRUE\b", re.IGNORECASE)
_SQL_READ_ONLY_START = re.compile(r"^\s*(SELECT|WITH)\b", re.IGNORECASE)


def check_sql(value: str) -> str | None:
    """Heuristic guard for a read-only SQL tool: one SELECT, no tricks."""
    if _SQL_TAUTOLOGY.search(value):
        return "boolean tautology (e.g. OR 1=1)"
    skeleton = _SQL_LITERAL.sub("''", value)
    if "--" in skeleton or "/*" in skeleton or "#" in skeleton:
        return "SQL comment sequence"
    if ";" in skeleton.rstrip().rstrip(";"):
        return "stacked statements"
    if not _SQL_READ_ONLY_START.match(skeleton):
        return "only read-only SELECT/WITH statements are allowed"
    write = _SQL_WRITE.search(skeleton)
    if write:
        return f"write/DDL keyword {write.group(0).upper()!r}"
    if _SQL_UNION.search(skeleton):
        return "UNION SELECT"
    timing = _SQL_TIMING.search(skeleton)
    if timing:
        name = timing.group(1) or timing.group(2)
        return f"time-based or file function {name.upper()!r}"
    return None
