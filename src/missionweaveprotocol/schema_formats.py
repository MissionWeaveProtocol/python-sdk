"""Shared JSON Schema format-checker configuration."""

from __future__ import annotations

import re

from jsonschema import FormatChecker
from jsonschema.exceptions import FormatError

_STANDARD_FORMAT_CHECKER = FormatChecker()
_ABSOLUTE_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
_MALFORMED_PERCENT_ESCAPE = re.compile(r"%(?![0-9A-Fa-f]{2})")
_IPV_FUTURE_PREFIX = re.compile(r"^[vV][0-9A-Fa-f]+\.")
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
        _STANDARD_FORMAT_CHECKER.check(value, "uri")
    except FormatError:
        return False
    return _MALFORMED_PERCENT_ESCAPE.search(value) is None and _has_valid_embedded_ipv4_address(
        value
    )


def _has_valid_embedded_ipv4_address(value: str) -> bool:
    scheme_end = value.find(":")
    if value[scheme_end + 1 : scheme_end + 3] != "//":
        return True
    authority_start = scheme_end + 3
    authority_end = len(value)
    for delimiter in "/?#":
        candidate = value.find(delimiter, authority_start)
        if candidate != -1:
            authority_end = min(authority_end, candidate)
    host_and_port = value[authority_start:authority_end].rsplit("@", 1)[-1]
    if not host_and_port.startswith("["):
        return True
    closing_bracket = host_and_port.find("]")
    if closing_bracket == -1:
        return True
    literal = host_and_port[1:closing_bracket]
    if _IPV_FUTURE_PREFIX.match(literal) is not None:
        return True
    tail = literal.rsplit(":", 1)[-1]
    if "." not in tail:
        return True
    octets = tail.split(".")
    return len(octets) == 4 and all(
        _DEC_OCTET.fullmatch(octet) is not None and int(octet) <= 255 for octet in octets
    )
