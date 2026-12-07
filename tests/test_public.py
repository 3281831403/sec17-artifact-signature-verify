"""Public acceptance tests for the artifact signature exercise (surface level)."""

from __future__ import annotations

import hashlib
import hmac

from artsig import STAGES, intake, profile, run_verify, signature, digest as digest_stage

D1 = "2f" * 32
D2 = "9c" * 32
NOW = "20261119T101500Z"
MAX_SIZE = 1 << 31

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


def signed(name="acme/api:1.4.2", size=4096, value=D1, keyids=("key-alpha",)):
    message = "KMS-HMAC-SHA256\n%s\n%s\n%s" % (name, size, value)
    signatures = [
        {
            "keyid": keyid,
            "mac": hmac.new(
                KEYS[keyid]["secret"].encode(), message.encode(), hashlib.sha256
            ).hexdigest(),
        }
        for keyid in keyids
    ]
    return {"name": name, "size": size, "digest": value, "signatures": signatures}


def trust(threshold=1, pins=None, now=NOW):
    return {"keys": dict(KEYS), "threshold": threshold, "now": now, "pins": dict(pins or {})}


def test_profile_and_single_signature():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["algorithm"] == "KMS-HMAC-SHA256"
    assert front["threshold"] == {"min": 1, "max": 3}

    out = run_verify({"artifacts": [signed()], "trust": trust()})
    assert out["state"] == "accepted" and out["stage"] == "emit"
    assert out["stages"] == list(STAGES)
    assert out["artifacts"][0]["keyids"] == ["key-alpha"]
    assert out["audit"][0]["artifacts"] == 1


def test_revoked_key_is_refused():
    out = run_verify(
        {"artifacts": [signed(keyids=("key-gamma", "key-gamma"))], "trust": trust(1)}
    )
    assert out["state"] == "rejected" and out["stage"] == "policy"
    assert out["reason"] == "threshold_not_met"
    assert out["artifacts"] == []


def test_duplicate_key_does_not_reach_threshold():
    out = run_verify(
        {"artifacts": [signed(keyids=("key-alpha", "key-alpha", "key-alpha"))], "trust": trust(2)}
    )
    assert out["state"] == "rejected" and out["reason"] == "threshold_not_met"


def test_uppercase_digest_is_refused():
    out = run_verify({"artifacts": [signed(value=D1.upper())], "trust": trust()})
    assert out["state"] == "rejected" and out["stage"] == "intake"
    assert out["reason"] == "malformed_artifact"


def test_pinned_digest_must_match():
    out = run_verify(
        {"artifacts": [signed()], "trust": trust(pins={"acme/api:1.4.2": D2})}
    )
    assert out["state"] == "rejected" and out["stage"] == "policy"
    assert out["reason"] == "not_pinned"