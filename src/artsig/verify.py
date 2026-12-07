"""Artifact signature verification: threshold, key rotation, revocation and pins."""

from __future__ import annotations

import hashlib
import hmac
import re

ERROR = "artifact rejected"
STAGES = ("intake", "digest", "signature", "policy", "emit")
ALGORITHM = "KMS-HMAC-SHA256"
MAX_SIZE = 1 << 32
MAX_ARTIFACTS = 4
MAX_SIGNATURES = 8
MAX_THRESHOLD = 3

NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,30}/[a-z0-9][a-z0-9._-]{0,60}:[A-Za-z0-9._-]{1,32}$")
DIGEST = re.compile(r"^[0-9a-f]{64}$")
MAC = re.compile(r"^[0-9a-f]{64}$")
STAMP = re.compile(r"^\d{8}T\d{6}Z$")

BUNDLE_KEYS = ("artifacts", "trust")
ARTIFACT_KEYS = ("name", "size", "digest", "signatures")
SIGNATURE_KEYS = ("keyid", "mac")
TRUST_KEYS = ("keys", "threshold", "now", "pins")
KEY_KEYS = ("secret", "not_before", "not_after", "state")


def _fail():
    raise ValueError(ERROR)


def profile():
    """Report the verification vocabulary and its budgets."""
    return {
        "stages": list(STAGES),
        "algorithm": ALGORITHM,
        "size": {"min": 1, "max": MAX_SIZE},
        "artifacts": MAX_ARTIFACTS,
        "signatures": MAX_SIGNATURES,
        "threshold": {"min": 1, "max": MAX_THRESHOLD},
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "reason": reason,
        "artifacts": [],
        "audit": [],
    }


def intake(artifact):
    """Validate the shape of one artifact record."""
    if not isinstance(artifact, dict) or set(artifact) != set(ARTIFACT_KEYS):
        _fail()
    name = artifact["name"]
    size = artifact["size"]
    value = artifact["digest"]
    signatures = artifact["signatures"]
    if not isinstance(name, str) or NAME.fullmatch(name) is None:
        _fail()
    if not isinstance(size, int) or isinstance(size, bool) or not 1 <= size <= MAX_SIZE:
        _fail()
    if not isinstance(value, str) or DIGEST.fullmatch(value) is None:
        _fail()
    if not isinstance(signatures, list) or len(signatures) > MAX_SIGNATURES:
        _fail()
    return {
        "state": "intaken",
        "stage": "intake",
        "stages": [STAGES[0]],
        "name": name,
        "size": size,
        "digest": value,
        "signatures": [dict(item) for item in signatures],
        "artifacts": [],
        "audit": [],
    }


def digest(state):
    """Bind name, size and digest into the signed message."""
    if state.get("stage") != "intake":
        return state
    message = "%s\n%s\n%s\n%s" % (ALGORITHM, state["name"], state["size"], state["digest"])
    return {
        "state": "digested",
        "stage": "digest",
        "stages": list(STAGES[:2]),
        "name": state["name"],
        "size": state["size"],
        "digest": state["digest"],
        "signatures": list(state["signatures"]),
        "message": message,
        "message_sha256": hashlib.sha256(message.encode("utf-8")).hexdigest(),
        "artifacts": [],
        "audit": [],
    }


def signature(state, keys):
    """Verify every detached signature against the trusted key material."""
    if state.get("stage") != "digest":
        return state
    if not isinstance(keys, dict) or not keys:
        _fail()
    verified = []
    for item in state["signatures"]:
        if not isinstance(item, dict) or set(item) != set(SIGNATURE_KEYS):
            _fail()
        keyid = item["keyid"]
        mac = item["mac"]
        if not isinstance(keyid, str) or not isinstance(mac, str):
            _fail()
        if MAC.fullmatch(mac) is None:
            _fail()
        if keyid not in keys:
            _fail()
        secret = keys[keyid]["secret"]
        expected = hmac.new(
            secret.encode("utf-8"), state["message"].encode("utf-8"), hashlib.sha256
        ).hexdigest()
        if hmac.compare_digest(expected, mac):
            verified.append(keyid)
    return {
        "state": "signed",
        "stage": "signature",
        "stages": list(STAGES[:3]),
        "name": state["name"],
        "size": state["size"],
        "digest": state["digest"],
        "verified": verified,
        "message_sha256": state["message_sha256"],
        "artifacts": [],
        "audit": [],
    }


def policy(state, keys, trust):
    """Apply threshold, key validity windows, revocation and release pins."""
    if state.get("stage") != "signature":
        return state
    if not isinstance(trust, dict) or set(trust) != set(TRUST_KEYS):
        _fail()
    threshold = trust["threshold"]
    now = trust["now"]
    pins = trust["pins"]
    if not isinstance(threshold, int) or isinstance(threshold, bool):
        _fail()
    if not 1 <= threshold <= MAX_THRESHOLD:
        _fail()
    if not isinstance(now, str) or STAMP.fullmatch(now) is None:
        _fail()
    if not isinstance(pins, dict):
        _fail()
    if not state["verified"]:
        return dict(
            state,
            stage="policy",
            stages=list(STAGES[:4]),
            decision="rejected",
            reason="no_signatures",
            accepted=[],
        )
    valid = []
    for keyid in sorted(set(state["verified"])):
        record = keys.get(keyid)
        if not isinstance(record, dict) or set(record) != set(KEY_KEYS):
            _fail()
        if record["state"] != "active":
            continue
        not_before = record["not_before"]
        not_after = record["not_after"]
        if not isinstance(not_before, str) or STAMP.fullmatch(not_before) is None:
            _fail()
        if not isinstance(not_after, str) or STAMP.fullmatch(not_after) is None:
            _fail()
        if now < not_before or now > not_after:
            continue
        valid.append(keyid)
    if len(valid) < threshold:
        return dict(
            state,
            stage="policy",
            stages=list(STAGES[:4]),
            decision="rejected",
            reason="threshold_not_met",
            accepted=[],
        )
    if pins and state["name"] not in pins:
        return dict(
            state,
            stage="policy",
            stages=list(STAGES[:4]),
            decision="rejected",
            reason="not_pinned",
            accepted=[],
        )
    if pins:
        pinned = pins[state["name"]]
        if not isinstance(pinned, str) or pinned != state["digest"]:
            return dict(
                state,
                stage="policy",
                stages=list(STAGES[:4]),
                decision="rejected",
                reason="not_pinned",
                accepted=[],
            )
    return dict(
        state,
        stage="policy",
        stages=list(STAGES[:4]),
        decision="accepted",
        reason="threshold_met",
        accepted=sorted(valid),
    )


def emit(records, threshold):
    """Emit the verification report and its audit record."""
    digest_value = hashlib.sha256(
        "".join("%s@%s" % (item["name"], item["digest"]) for item in records).encode("utf-8")
    ).hexdigest()[:16]
    return {
        "state": "accepted",
        "stage": "emit",
        "stages": list(STAGES),
        "reason": "threshold_met",
        "artifacts": [dict(item) for item in records],
        "audit": [{"artifacts": len(records), "threshold": threshold, "digest": digest_value}],
    }


def run_verify(bundle):
    """Drive intake, digest, signature, policy and emit over a release batch."""
    if not isinstance(bundle, dict) or set(bundle) != set(BUNDLE_KEYS):
        return _rejected("intake", "malformed_bundle")
    trust = bundle["trust"]
    artifacts = bundle["artifacts"]
    if not isinstance(trust, dict) or set(trust) != set(TRUST_KEYS):
        return _rejected("intake", "malformed_trust")
    if not isinstance(artifacts, list) or not 1 <= len(artifacts) <= MAX_ARTIFACTS:
        return _rejected("intake", "malformed_artifacts")
    keys = trust["keys"]
    records = []
    for raw in artifacts:
        try:
            state = intake(raw)
        except (ValueError, TypeError, KeyError, AttributeError):
            return _rejected("intake", "malformed_artifact")
        try:
            state = digest(state)
        except (ValueError, TypeError, KeyError, AttributeError):
            return _rejected("digest", "malformed_message")
        try:
            state = signature(state, keys)
        except (ValueError, TypeError, KeyError, AttributeError):
            return _rejected("signature", "malformed_signature")
        try:
            state = policy(state, keys, trust)
        except (ValueError, TypeError, KeyError, AttributeError):
            return _rejected("policy", "malformed_policy")
        if state["decision"] != "accepted":
            return {
                "state": "rejected",
                "stage": "policy",
                "stages": list(STAGES[:4]),
                "reason": state["reason"],
                "artifacts": [],
                "audit": [],
            }
        records.append(
            {
                "name": state["name"],
                "size": state["size"],
                "digest": state["digest"],
                "keyids": list(state["accepted"]),
                "message_sha256": state["message_sha256"],
            }
        )
    return emit(records, trust["threshold"])