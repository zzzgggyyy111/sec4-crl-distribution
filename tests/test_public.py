"""Public tests for the CRL distribution engine."""

from __future__ import annotations

import copy

from engine.crld.dist import (
    _sign,
    check_baseline,
    check_signature,
    distribute,
    merge,
    parse_package,
)

KEY = "issuer-key-2026"


def test_parse_package_normalizes_versions_and_entries() -> None:
    doc = {
        "kind": "delta",
        "version": "10",
        "base_version": "9",
        "entries": [{"serial": "0a1b", "reason": "key_compromise"}],
        "signature": "deadbeef",
        "issuer": "root-ca",
    }

    parsed = parse_package(doc)

    assert parsed["kind"] == "delta"
    assert parsed["version"] == 10
    assert parsed["base_version"] == 9
    assert parsed["signature"] == "deadbeef"
    assert parsed["issuer"] == "root-ca"
    assert [entry["serial"] for entry in parsed["entries"]] == ["0A1B"]
    assert parsed["entries"][0]["action"] == "revoke"


def test_signature_covers_package_body() -> None:
    package = {
        "kind": "delta",
        "version": 5,
        "base_version": 4,
        "entries": [
            {"serial": "AA", "reason": "key_compromise", "action": "revoke"}
        ],
    }
    package["signature"] = _sign(package, KEY)

    assert check_signature(package, KEY) is True
    assert check_signature(package, "other-key") is False

    tampered = copy.deepcopy(package)
    tampered["entries"][0]["reason"] = "affiliation_changed"

    assert check_signature(tampered, KEY) is False


def test_delta_baseline_must_match_current_version() -> None:
    current = {"kind": "full", "version": 4, "entries": [{"serial": "AA"}]}
    matching = {
        "kind": "delta",
        "version": 5,
        "base_version": 4,
        "entries": [{"serial": "BB"}],
    }
    stale = {
        "kind": "delta",
        "version": 5,
        "base_version": 3,
        "entries": [{"serial": "BB"}],
    }

    assert check_baseline(matching, current) is True
    assert check_baseline(stale, current) is False


def test_merge_extends_full_package() -> None:
    full = {
        "kind": "full",
        "version": 4,
        "entries": [{"serial": "AA"}, {"serial": "BB"}],
    }
    delta = {
        "kind": "delta",
        "version": 5,
        "base_version": 4,
        "entries": [{"serial": "CC"}],
    }

    merged = merge(full, delta)

    assert merged["version"] == 5
    assert [entry["serial"] for entry in merged["entries"]] == ["AA", "BB", "CC"]


def test_distribution_keeps_nodes_independent() -> None:
    nodes = {
        "edge-a": {"version": 8, "entries": []},
        "edge-b": {"version": 8, "entries": []},
    }
    package = {
        "kind": "full",
        "version": 9,
        "entries": [{"serial": "AA"}, {"serial": "BB"}],
    }
    package["signature"] = _sign(package, KEY)

    outcome = distribute(nodes, package, {"key": KEY})

    first = outcome["nodes"]["edge-a"]
    second = outcome["nodes"]["edge-b"]

    assert outcome["delivered"] == 2
    assert first["version"] == 9
    assert second["version"] == 9
    assert [entry["serial"] for entry in first["entries"]] == ["AA", "BB"]
    assert [entry["serial"] for entry in second["entries"]] == ["AA", "BB"]

    first["entries"].append({"serial": "CC", "reason": "x", "action": "revoke"})

    assert [entry["serial"] for entry in second["entries"]] == ["AA", "BB"]