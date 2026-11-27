"""IPv6 extension header chain security checks."""

from __future__ import annotations

SUPPORTED_TYPES = frozenset(
    {
        "hop_by_hop",
        "routing",
        "fragment",
        "destination",
        "authentication",
        "mobility",
    }
)

MIN_HEADER_LENGTH = 8
MAX_HEADER_LENGTH = 2048
LENGTH_ALIGNMENT = 8
DEFAULT_MAX_HEADERS = 8


def parse_chain(raw):
    """Parse a raw extension header sequence into a normalized chain.

    Every header in the sequence is parsed; the returned chain preserves the
    full order so that callers validate the complete extension header chain
    rather than only its first element.
    """
    if not isinstance(raw, (list, tuple)):
        raise ValueError("raw chain must be a sequence")
    chain = []
    for item in raw:
        if not isinstance(item, dict):
            raise ValueError("each header must be a mapping")
        header_type = item.get("type")
        if not isinstance(header_type, str) or not header_type:
            raise ValueError("header type must be a non-empty string")
        chain.append({"type": header_type, "length": item.get("length")})
    return chain


def _max_headers(policy):
    """Return the policy's header limit, or None when it is invalid."""
    limit = policy.get("max_headers", DEFAULT_MAX_HEADERS)
    if not isinstance(limit, int) or isinstance(limit, bool) or limit < 1:
        return None
    return limit


def check_count(chain, policy):
    """Return True when the chain length is within the policy limit."""
    limit = _max_headers(policy)
    if limit is None:
        return False
    return len(chain) <= limit


def _allowed_set(allowed):
    """Normalize an allow-list argument to a set of type names."""
    if allowed is None:
        return set(SUPPORTED_TYPES)
    if isinstance(allowed, dict):
        allowed = allowed.get("allowed_types")
        if allowed is None:
            return set(SUPPORTED_TYPES)
    return set(allowed)


def check_type(header, allowed=None):
    """Return True when the header type is supported and allowed."""
    header_type = header.get("type")
    if header_type not in SUPPORTED_TYPES:
        return False
    return header_type in _allowed_set(allowed)


def check_hop_by_hop(chain, policy=None):
    """Return True when hop-by-hop headers only appear at the chain head."""
    for index, header in enumerate(chain):
        if header.get("type") == "hop_by_hop" and index != 0:
            return False
    return True


def check_fragment(chain):
    """Return True when the chain contains no fragment header."""
    return all(header.get("type") != "fragment" for header in chain)


def validate_chain(chain, policy=None):
    """Return the list of structural problems found in a chain.

    ``policy`` is optional and may be either the policy mapping or the
    allow-list of types; when omitted every supported type is accepted.
    """
    issues = []
    allowed = None
    if isinstance(policy, dict):
        if not check_count(chain, policy):
            issues.append(
                f"too many headers: {len(chain)} > "
                f"{policy.get('max_headers', DEFAULT_MAX_HEADERS)}"
            )
        allowed = _allowed_set(policy.get("allowed_types"))
    elif policy is not None:
        allowed = _allowed_set(policy)
    for index, header in enumerate(chain):
        header_type = header.get("type")
        if header_type not in SUPPORTED_TYPES:
            issues.append(f"unknown type at index {index}: {header_type}")
        elif allowed is not None and header_type not in allowed:
            issues.append(f"type not allowed at index {index}: {header_type}")
    if not check_hop_by_hop(chain):
        issues.append("hop_by_hop header must be the first header")
    if not check_fragment(chain):
        issues.append("fragment header is not allowed")
    return issues


def verify_chain(chain, policy):
    """Return a verification summary for one extension header chain."""
    policy = policy or {}
    if not chain:
        return {"ok": True, "issues": [], "count": 0, "types": []}
    issues = []
    limit = _max_headers(policy)
    if limit is None or len(chain) > limit:
        issues.append(
            f"too many headers: {len(chain)} > {policy.get('max_headers', DEFAULT_MAX_HEADERS)}"
        )
    allowed = _allowed_set(policy.get("allowed_types"))
    for index, header in enumerate(chain):
        if not check_type(header, allowed):
            issues.append(f"type not allowed at index {index}: {header.get('type')}")
    if not check_hop_by_hop(chain):
        issues.append("hop_by_hop header must be the first header")
    if not check_fragment(chain):
        issues.append("fragment header is not allowed")
    return {
        "ok": not issues,
        "issues": issues,
        "count": len(chain),
        "types": [header.get("type") for header in chain],
    }


def header_batch(packets, policy):
    """Verify a batch of chains, returning one result per packet."""
    results = [verify_chain(packet, policy) for packet in packets]
    return {
        "ok": all(result["ok"] for result in results),
        "results": results,
        "count": len(packets),
    }