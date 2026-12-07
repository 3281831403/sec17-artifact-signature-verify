"""Regression tests for the four audited bypasses in the release gate.

Each test pins one attack surface named in the audit: threshold counting,
byte-exact signer/mac matching, key state windows, and release pins.
"""

from __future__ import annotations

import copy
import hashlib
import hmac

from artsig import run_verify

D1 = "2f" * 32
D2 = "9c" * 32
NOW = "20261119T101500Z"

KEYS = {
    "key-alpha": {
        "secret": "alpha-secret-0001",
        "not_before": "20260101T000000Z",
        "not_after": "20261231T235959Z",
        "state": "active",
    },
    "key-beta": {
        "secret": "beta-secret-0002",
        "not_before": "20260101T000000Z",
        "not_after": "20261231T235959Z",
        "state": "active",
    },
    "key-gamma": {
        "secret": "gamma-secret-0003",
        "not_before": "20260101T000000Z",
        "not_after": "20261231T235959Z",
        "state": "revoked",
    },
}


def _mac(secret, name, size, value):
    message = "KMS-HMAC-SHA256\n%s\n%s\n%s" % (name, size, value)
    return hmac.new(secret.encode(), message.encode(), hashlib.sha256).hexdigest()


def artifact(name="acme/api:1.4.2", size=4096, value=D1, keyids=("key-alpha",)):
    return {
        "name": name,
        "size": size,
        "digest": value,
        "signatures": [
            {"keyid": keyid, "mac": _mac(KEYS[keyid]["secret"], name, size, value)}
            for keyid in keyids
        ],
    }


def trust(threshold=1, pins=None, now=NOW, keys=None):
    return {
        "keys": dict(keys or KEYS),
        "threshold": threshold,
        "now": now,
        "pins": dict(pins or {}),
    }


def verdict(out):
    return out["state"], out["stage"], out["reason"], out["artifacts"]


def test_threshold_counts_distinct_subjects_and_accepts_exactly():
    out = run_verify({"artifacts": [artifact(keyids=("key-alpha", "key-beta"))], "trust": trust(2)})
    assert out["state"] == "accepted" and out["stage"] == "emit"
    assert out["artifacts"][0]["keyids"] == ["key-alpha", "key-beta"]

    repeated = run_verify(
        {"artifacts": [artifact(keyids=("key-alpha", "key-alpha"))], "trust": trust(2)}
    )
    assert verdict(repeated) == ("rejected", "policy", "threshold_not_met", [])


def test_mac_and_signer_must_be_byte_exact():
    bad_mac = artifact()
    bad_mac["signatures"][0]["mac"] = _mac(
        KEYS["key-alpha"]["secret"], "acme/api:1.4.2", 4096, D1
    ).upper()
    out = run_verify({"artifacts": [bad_mac], "trust": trust()})
    assert out["stage"] == "signature"
    assert out["reason"] == "malformed_signature"

    bad_signer = artifact()
    bad_signer["signatures"][0]["keyid"] = "KEY-ALPHA"
    out = run_verify({"artifacts": [bad_signer], "trust": trust()})
    assert out["stage"] == "signature"
    assert out["reason"] == "malformed_signature"


def test_key_state_and_expiry_are_both_enforced():
    expired = copy.deepcopy(KEYS)
    expired["key-alpha"]["not_after"] = "20260101T000000Z"
    out = run_verify({"artifacts": [artifact()], "trust": trust(keys=expired)})
    assert out["reason"] == "threshold_not_met"

    live = copy.deepcopy(KEYS)
    live["key-alpha"]["not_before"] = NOW
    live["key-alpha"]["not_after"] = NOW
    assert run_verify({"artifacts": [artifact()], "trust": trust(keys=live)})["state"] == "accepted"

    revoked = run_verify(
        {"artifacts": [artifact(keyids=("key-gamma", "key-gamma"))], "trust": trust(1)}
    )
    assert verdict(revoked) == ("rejected", "policy", "threshold_not_met", [])


def test_pins_apply_verbatim_and_only_when_non_empty():
    pinned = run_verify({"artifacts": [artifact()], "trust": trust(pins={"acme/api:1.4.2": D1})})
    assert pinned["state"] == "accepted"

    mismatch = run_verify({"artifacts": [artifact()], "trust": trust(pins={"acme/api:1.4.2": D2})})
    assert verdict(mismatch) == ("rejected", "policy", "not_pinned", [])

    missing = run_verify({"artifacts": [artifact()], "trust": trust(pins={"other/api:1": D1})})
    assert verdict(missing) == ("rejected", "policy", "not_pinned", [])

    unpinned = run_verify({"artifacts": [artifact()], "trust": trust(pins={})})
    assert unpinned["state"] == "accepted"


def test_signatureless_artifact_is_rejected_with_dedicated_reason():
    bare = {"name": "acme/api:1.4.2", "size": 4096, "digest": D1, "signatures": []}
    out = run_verify({"artifacts": [bare], "trust": trust()})
    assert verdict(out) == ("rejected", "policy", "no_signatures", [])


def test_batch_rolls_back_and_is_idempotent_without_input_mutation():
    bundle = {
        "artifacts": [artifact(), artifact(keyids=("key-gamma",))],
        "trust": trust(1),
    }
    snapshot = copy.deepcopy(bundle)
    first = run_verify(bundle)
    second = run_verify(bundle)
    assert first == second
    assert bundle == snapshot
    assert verdict(first) == ("rejected", "policy", "threshold_not_met", [])
    assert first["audit"] == []
