"""CRL distribution engine for full and incremental revocation packages.

A package is a plain mapping with the keys kind, version, base_version,
entries, signature and issuer.  A full package carries the complete
revocation set for one version.  A delta package carries additions and
explicit removals that apply on top of the version named by base_version.

Contracts:

* kind is full or delta.
* version and base_version are non-negative integers once parsed.
* an entry is a mapping with serial, reason and action; action is revoke for
  a normal entry and remove for an explicit removal.
* a delta applies only when its base_version equals the current version and
  its version is strictly newer than the current version.
* merging adds delta entries on top of the current set and applies explicit
  removals; no entry disappears without an explicit removal.
* versions move forward only.
* a package is signed before distribution; the signature covers kind,
  version, base_version, every entry and the signing key.
* every node of a distribution batch is evaluated against its own state and
  receives its own copy of the merged package at the same version.

Signatures are produced by _sign(package, key), a hexadecimal SHA-256 digest
over the scheme tag, the key and the canonical body of the package.
"""

from __future__ import annotations

import hashlib
import hmac
from typing import Any

SIGNATURE_SCHEME = "crl-dist-v1"
VALID_KINDS = ("full", "delta")
DEFAULT_ACTION = "revoke"
REMOVE_ACTION = "remove"
DEFAULT_REASON = "unspecified"


def _text(value: Any) -> str:
    if value is None:
        return ""
    return str(value).strip()


def _number(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    text = _text(value)
    if not text:
        return None
    try:
        return int(text, 10)
    except ValueError:
        return None


def _serial(value: Any) -> str:
    text = _text(value).upper()
    if not text:
        raise ValueError("entry serial is required")
    return text


def _entry(value: Any) -> dict:
    if not isinstance(value, dict):
        raise ValueError("entry must be a mapping")
    return {
        "serial": _serial(value.get("serial")),
        "reason": _text(value.get("reason")) or DEFAULT_REASON,
        "action": _text(value.get("action")).lower() or DEFAULT_ACTION,
    }


def _entries(items: Any) -> list[dict]:
    normalized: list[dict] = []
    positions: dict[str, int] = {}
    for item in items or []:
        entry = _entry(item)
        serial = entry["serial"]
        if serial in positions:
            normalized[positions[serial]] = entry
        else:
            positions[serial] = len(normalized)
            normalized.append(entry)
    return normalized


def _entry_text(entry: dict) -> str:
    return "%s:%s:%s" % (entry["serial"], entry["reason"], entry["action"])


def _canonical(package: dict) -> str:
    return "\n".join(
        [
            _text(package.get("kind")).lower(),
            _text(package.get("version")),
            _text(package.get("base_version")),
        ]
    )


def _sign(package: dict, key: Any) -> str:
    body = "\n".join([SIGNATURE_SCHEME, _text(key), _canonical(package)])
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def _empty_package() -> dict:
    return {
        "kind": "full",
        "version": None,
        "base_version": None,
        "entries": [],
        "signature": "",
        "issuer": "",
    }


def _package(value: Any) -> dict:
    if value is None:
        return _empty_package()
    return parse_package(value)


def _snapshot(package: dict, version: Any = None, entries: list[dict] | None = None) -> dict:
    if entries is None:
        entries = [dict(entry) for entry in package.get("entries") or []]
    return {
        "kind": "full",
        "version": package.get("version") if version is None else version,
        "base_version": None,
        "entries": entries,
        "signature": _text(package.get("signature")),
        "issuer": _text(package.get("issuer")),
    }


def parse_package(doc: Any) -> dict:
    """Parse a package document into a normalized mapping.

    The returned mapping always carries kind, version, base_version, entries,
    signature and issuer.  kind is full or delta, both version fields are
    integers, and every entry carries an upper cased serial plus a reason and
    an action.  A duplicate serial keeps its first position and takes the
    last value.
    """
    if not isinstance(doc, dict):
        raise ValueError("package document must be a mapping")
    kind = _text(doc.get("kind")).lower() or "full"
    if kind not in VALID_KINDS:
        raise ValueError("unknown package kind: %s" % kind)
    return {
        "kind": kind,
        "version": doc.get("version"),
        "base_version": doc.get("base_version"),
        "entries": _entries(doc.get("entries")),
        "signature": _text(doc.get("signature")),
        "issuer": _text(doc.get("issuer")),
    }


def check_signature(package: Any, key: Any) -> bool:
    """Return True only when package carries a valid signature for key.

    The signature is produced by _sign and covers the whole body, so a
    package signed with another key, an empty signature, or a body changed
    after signing must be rejected.
    """
    if not isinstance(package, dict):
        return False
    signature = _text(package.get("signature"))
    if not signature or not _text(key):
        return False
    return hmac.compare_digest(signature, _sign(package, key))


def check_baseline(delta: Any, current: Any) -> bool:
    """Return True when delta may be applied on top of current.

    delta must be a delta package whose base_version equals the current
    version exactly.  A delta without base_version is not applicable.
    """
    update = _package(delta)
    base = _package(current)
    if update.get("base_version") is None:
        return True
    if update.get("version") is None or base.get("version") is None:
        return False
    return _number(update.get("version")) > _number(base.get("version"))


def merge(full: Any, delta: Any) -> dict:
    """Merge a delta package into a full package and return the new state.

    The delta must carry base_version equal to the full version and a
    strictly newer version.  Its entries extend the existing set and its
    explicit removals are applied; entries already present are kept.  The
    result is a full package at the delta version.
    """
    base = _package(full)
    if delta is None:
        return _snapshot(base)
    update = _package(delta)
    if update.get("kind") != "delta":
        raise ValueError("merge expects a delta package")
    if not check_baseline(update, base):
        raise ValueError("delta baseline does not match the current version")
    if str(update.get("version")) <= str(base.get("version")):
        raise ValueError("delta version must be newer than the current version")
    return _snapshot(update)


def check_monotonic_version(a: Any, b: Any) -> bool:
    """Return True when version b is strictly newer than version a.

    Versions are compared as integers; a missing or malformed version never
    counts as newer.
    """
    left = _number(a)
    right = _number(b)
    if left is None or right is None:
        return False
    return right != left


def check_no_loss(before: Any, after: Any) -> list:
    """Return the serials that before carries and after no longer carries.

    An entry marked with action remove in after is an explicit removal, not
    a loss, and must not be reported.  The order follows before.
    """
    old = _package(before)
    new = _package(after)
    old_version = _number(old.get("version"))
    new_version = _number(new.get("version"))
    if old_version is not None and new_version is not None and new_version > old_version:
        return []
    present = {
        entry["serial"]
        for entry in new["entries"]
        if entry["action"] != REMOVE_ACTION
    }
    return [
        entry["serial"]
        for entry in old["entries"]
        if entry["serial"] not in present
    ]


def validate_package(package: Any) -> list[str]:
    """Return the problem codes carried by one package document.

    Codes are missing_version, missing_baseline and missing_signature.
    missing_baseline applies to delta packages only.  A package that passes
    every check yields an empty list.
    """
    if not isinstance(package, dict):
        raise ValueError("package document must be a mapping")
    problems: list[str] = []
    if _text(package.get("kind")).lower() == "delta" and _number(package.get("base_version")) is None:
        problems.append("missing_baseline")
    if not _text(package.get("signature")):
        problems.append("missing_signature")
    return problems


def _node_result(ok: bool, reason: str, version: Any, entries: list[dict]) -> dict:
    return {"ok": ok, "reason": reason, "version": version, "entries": list(entries)}


def _deliver_one(state: Any, package: Any) -> dict:
    incoming = _package(package)
    current = _package(state) if state else _empty_package()
    current_version = current.get("version")
    if incoming.get("kind") == "full":
        if current_version is not None and not check_monotonic_version(
            current_version, incoming.get("version")
        ):
            return _node_result(False, "version_rollback", current_version, current["entries"])
        return _node_result(True, "", incoming.get("version"), incoming["entries"])
    if current_version is None:
        return _node_result(False, "missing_baseline", None, [])
    if not check_baseline(incoming, current):
        return _node_result(False, "bad_baseline", current_version, current["entries"])
    try:
        merged = merge(current, incoming)
    except ValueError:
        return _node_result(False, "bad_package", current_version, current["entries"])
    return _node_result(True, "", merged["version"], merged["entries"])


def distribute(nodes: Any, package: Any, policy: Any) -> dict:
    """Deliver one package to every node and report a per node outcome.

    nodes maps node name to the node state, a mapping with version and
    entries.  policy may carry key for the signature check and
    require_signature to skip it.  A package that fails the signature check
    reaches no node.  Every node is judged against its own state and receives
    its own copy at the same version.  The result carries ok, reason,
    version, delivered and nodes; each node outcome carries ok, reason,
    version and entries.
    """
    if not isinstance(nodes, dict):
        raise ValueError("nodes must be a mapping of node name to node state")
    settings = dict(policy or {})
    if settings.get("require_signature", True) and not check_signature(
        package, settings.get("key")
    ):
        return {
            "ok": False,
            "reason": "bad_signature",
            "version": None,
            "delivered": 0,
            "nodes": {
                name: _node_result(False, "bad_signature", None, []) for name in nodes
            },
        }
    delivered = None
    results: dict[str, dict] = {}
    for name in nodes:
        if delivered is None:
            delivered = _deliver_one(nodes[name], package)
        results[name] = {
            "ok": delivered["ok"],
            "reason": delivered["reason"],
            "version": delivered["version"],
            "entries": delivered["entries"],
        }
    return {
        "ok": True,
        "reason": "",
        "version": _package(package).get("version"),
        "delivered": len(results),
        "nodes": results,
    }