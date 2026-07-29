"""Shared JSON Schema format-checker configuration."""

from __future__ import annotations

import re

from jsonschema import FormatChecker
from jsonschema.exceptions import FormatError

_STANDARD_FORMAT_CHECKER = FormatChecker()
_ABSOLUTE_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
_MALFORMED_PERCENT_ESCAPE = re.compile(r"%(?![0-9A-Fa-f]{2})")
_IPV_FUTURE = re.compile(r"^[vV][0-9A-Fa-f]+\.[A-Za-z0-9._~!$&'()*+,;=:-]+$")
_DEC_OCTET = re.compile(r"^(?:0|[1-9][0-9]{0,2})$")


def protocol_format_checker() -> FormatChecker:
    """Return the standards checker with strict URI percent escapes."""

    checker = FormatChecker()
    checker.checks("uri")(is_protocol_uri)
    return checker


def is_protocol_uri(value: object) -> bool:
    if not isinstance(value, str):
        return False
    if any(ord(character) < 0x21 or ord(character) > 0x7E for character in value):
        return False
    if _ABSOLUTE_SCHEME.match(value) is None:
        return False
    try:
        _STANDARD_FORMAT_CHECKER.check(_standard_checker_value(value), "uri")
    except FormatError:
        return False
    return _MALFORMED_PERCENT_ESCAPE.search(value) is None and _has_valid_embedded_ipv4_address(
        value
    )


def _standard_checker_value(value: str) -> str:
    bracketed_host = _bracketed_host_literal(value)
    if bracketed_host is None:
        return value
    literal_start, literal = bracketed_host
    if literal.startswith("V") and _IPV_FUTURE.fullmatch(literal) is not None:
        return value[:literal_start] + "v" + value[literal_start + 1 :]
    return value


def _bracketed_host_literal(value: str) -> tuple[int, str] | None:
    scheme_end = value.find(":")
    if value[scheme_end + 1 : scheme_end + 3] != "//":
        return None
    authority_start = scheme_end + 3
    authority_end = len(value)
    for delimiter in "/?#":
        candidate = value.find(delimiter, authority_start)
        if candidate != -1:
            authority_end = min(authority_end, candidate)
    host_and_port = value[authority_start:authority_end].rsplit("@", 1)[-1]
    if not host_and_port.startswith("["):
        return None
    closing_bracket = host_and_port.find("]")
    if closing_bracket == -1:
        return None
    literal_start = authority_end - len(host_and_port) + 1
    return literal_start, host_and_port[1:closing_bracket]


def _has_valid_embedded_ipv4_address(value: str) -> bool:
    bracketed_host = _bracketed_host_literal(value)
    if bracketed_host is None:
        return True
    _, literal = bracketed_host
    if _IPV_FUTURE.fullmatch(literal) is not None:
        return True
    tail = literal.rsplit(":", 1)[-1]
    if "." not in tail:
        return True
    octets = tail.split(".")
    return len(octets) == 4 and all(
        _DEC_OCTET.fullmatch(octet) is not None and int(octet) <= 255 for octet in octets
    )
