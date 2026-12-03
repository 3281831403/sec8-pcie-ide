"""PCIe IDE streams: PCRC prefixes, IV layout, TLP sealing, aggregated MACs,
key set ratcheting and the stream stage machine.

A stream walks ``requested -> configured -> keyed -> sealed -> verified``.
Every transition moves exactly one stage forward and returns a *new* session;
the input session is never mutated, so a failed stage leaves the caller-visible
session exactly as it was on entry.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import re

STAGES = ("requested", "configured", "keyed", "sealed", "verified")

KEY_LEN = 32          # every rx/tx key is 32 raw bytes
TAG_LEN = 16          # tags are the first 16 bytes of the SHA-256 digest
PCRC_LEN = 8          # prefix control value: 8 raw bytes, lowercase hex
STREAM_ID_LEN = 2     # stream id: 16-bit unsigned, big-endian
COUNTER_LEN = 6       # packet counter: 48-bit unsigned, big-endian, from one
IV_LEN = PCRC_LEN + STREAM_ID_LEN + COUNTER_LEN  # the IV is exactly 16 bytes
MAX_AGGR = 8          # an aggregate batch holds one to eight TLPs
MAX_STREAM_ID = (1 << 16) - 1
MAX_COUNTER = (1 << 48) - 1
MAX_KEY_SET_ID = 0xFF

SPEC_KEYS = {"pcrc", "stream_id", "keysets", "tpls", "aggr_size"}
TLP_ENTRY_FIELDS = {"counter", "payload", "k_set"}
SEALED_TLP_FIELDS = {"counter", "iv", "ciphertext", "tag"}
KEYSET_FIELDS = {"k_set", "rx", "tx"}

_HEX_LOWER = re.compile(r"[0-9a-f]+\Z")


def _hex_bytes(value, what, size=None):
    """Decode a non-empty, lowercase, whole-byte hexadecimal string.

    When ``size`` is given the decoded value must be exactly that many bytes.
    Every malformed input raises ``ValueError`` (never ``KeyError`` or
    ``binascii.Error`` escaping the contract).
    """
    if not isinstance(value, str) or not value or not _HEX_LOWER.match(value):
        raise ValueError("%s must be a non-empty lowercase hexadecimal string" % what)
    if len(value) % 2:
        raise ValueError("%s must encode whole bytes" % what)
    if size is not None and len(value) != size * 2:
        raise ValueError("%s must be exactly %d bytes (%d hex characters)"
                         % (what, size, size * 2))
    return bytes.fromhex(value)


def _whole(value, what, low, high):
    """Validate a genuine integer (booleans are not integers) within range."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("%s must be an unsigned integer" % what)
    if not low <= value <= high:
        raise ValueError("%s is out of range [%d, %d]" % (what, low, high))
    return value


def parse_pcrc(text):
    """Validate the fixed 8-byte lowercase-hex PCRC prefix control value.

    The all-zero prefix is the marker for an unconfigured stream and is
    rejected.  The validated text is returned unchanged.
    """
    prefix = _hex_bytes(text, "PCRC prefix", PCRC_LEN)
    if prefix == b"\x00" * PCRC_LEN:
        raise ValueError("the all-zero PCRC prefix means the stream is unconfigured")
    return text


def build_iv(pcrc, stream_id, counter):
    """Build the 16-byte IDE IV as ``PCRC(8) || stream id(2) || counter(6)``.

    All segments are written big-endian; the stream id is a 16-bit unsigned
    integer and the counter a 48-bit unsigned integer starting at one.
    Any segment out of range is rejected.  The IV is returned as lowercase hex.
    """
    prefix = _hex_bytes(parse_pcrc(pcrc), "PCRC prefix", PCRC_LEN)
    identifier = _whole(stream_id, "stream id", 0, MAX_STREAM_ID)
    value = _whole(counter, "IDE counter", 1, MAX_COUNTER)
    return (
        prefix
        + identifier.to_bytes(STREAM_ID_LEN, "big")
        + value.to_bytes(COUNTER_LEN, "big")
    ).hex()


def _packet_tag(key_bytes, iv_bytes, counter, plaintext):
    """Single-packet tag: first 16 bytes of SHA-256 over the raw bytes of

    ``key || IV || 6-byte big-endian counter || plaintext``.  Every component
    must be present and well formed by the caller's validation.
    """
    return hashlib.sha256(
        key_bytes
        + iv_bytes
        + counter.to_bytes(COUNTER_LEN, "big")
        + plaintext
    ).digest()[:TAG_LEN]


def aggr_hash(key, iv, payloads):
    """Aggregate MAC for one batch of one to eight plaintexts.

    Covers the raw bytes of ``key || the first packet's IV || every batch
    plaintext`` in batch order, truncated to 16 bytes and returned as lowercase
    hex (32 characters).  Empty batches and batches larger than eight are
    rejected, as are malformed keys, IVs or plaintexts.
    """
    key_bytes = _hex_bytes(key, "IDE key", KEY_LEN)
    iv_bytes = _hex_bytes(iv, "aggregate IV", IV_LEN)
    if not isinstance(payloads, (list, tuple)) or not 1 <= len(payloads) <= MAX_AGGR:
        raise ValueError("an aggregate batch must contain between 1 and %d TLPs"
                         % MAX_AGGR)
    blob = b"".join(_hex_bytes(payload, "TLP plaintext") for payload in payloads)
    return hashlib.sha256(key_bytes + iv_bytes + blob).hexdigest()[:TAG_LEN * 2]


def _keystream(key_bytes, iv_bytes, counter, length):
    """Deterministic HMAC-SHA256 keystream shared by sealing and opening.

    Blocks are ``HMAC(key, IV || counter(6 BE) || block(4 BE))`` and are
    concatenated until ``length`` bytes are available.
    """
    seed = iv_bytes + counter.to_bytes(COUNTER_LEN, "big")
    stream = b""
    block = 0
    while len(stream) < length:
        stream += hmac.new(
            key_bytes, seed + block.to_bytes(4, "big"), hashlib.sha256
        ).digest()
        block += 1
    return stream[:length]


def seal_tlp(key, pcrc, stream_id, counter, payload):
    """Seal one IDE TLP: build the canonical IV, XOR with the keystream and
    produce the truncated single-packet tag.

    Returns the self-contained packet ``{counter, iv, ciphertext, tag}`` with
    all byte fields encoded as lowercase hex.
    """
    key_bytes = _hex_bytes(key, "IDE key", KEY_LEN)
    data = _hex_bytes(payload, "TLP payload")
    value = _whole(counter, "IDE counter", 1, MAX_COUNTER)
    iv = build_iv(pcrc, stream_id, value)
    iv_bytes = bytes.fromhex(iv)
    stream = _keystream(key_bytes, iv_bytes, value, len(data))
    ciphertext = bytes(left ^ right for left, right in zip(data, stream)).hex()
    tag = _packet_tag(key_bytes, iv_bytes, value, data).hex()
    return {"counter": value, "iv": iv, "ciphertext": ciphertext, "tag": tag}


def open_tlp(key, pcrc, stream_id, tlp):
    """Open one sealed IDE TLP following the mandated receive order.

    1. Verify the carried IV together with the counter against the PCRC and
       stream id (a constant-time fixed-length byte comparison).
    2. Decrypt with the same keystream derived from that IV and counter.
    3. Recompute the truncated packet tag over key, IV, 6-byte counter and
       the decrypted plaintext and compare it in constant time.

    Any failure raises ``ValueError``; missing or malformed fields are reported
    as a rejected packet rather than escaping as ``KeyError``/``TypeError``.
    On success the plaintext is returned as lowercase hex.
    """
    key_bytes = _hex_bytes(key, "IDE key", KEY_LEN)
    if (
        not isinstance(tlp, dict)
        or not SEALED_TLP_FIELDS <= set(tlp)
        or set(tlp) - SEALED_TLP_FIELDS - {"k_set"}
    ):
        raise ValueError(
            "sealed TLP must provide counter, iv, ciphertext and tag; an "
            "optional k_set may be present"
        )

    # Step 1: the carried IV must be exactly the canonical IV for the PCRC,
    # stream id and the packet's counter.
    value = _whole(tlp["counter"], "IDE counter", 1, MAX_COUNTER)
    expected_iv = bytes.fromhex(build_iv(pcrc, stream_id, value))
    received_iv = _hex_bytes(tlp["iv"], "TLP IV", IV_LEN)
    if not hmac.compare_digest(received_iv, expected_iv):
        raise ValueError("TLP IV does not match its PCRC, stream id and counter")

    # Step 2: decrypt with the same keystream the sender used.
    cipher = _hex_bytes(tlp["ciphertext"], "TLP ciphertext")
    stream = _keystream(key_bytes, received_iv, value, len(cipher))
    data = bytes(left ^ right for left, right in zip(cipher, stream))

    # Step 3: fixed-length constant-time tag verification.
    expected_tag = _packet_tag(key_bytes, received_iv, value, data)
    received_tag = _hex_bytes(tlp["tag"], "TLP tag", TAG_LEN)
    if not hmac.compare_digest(expected_tag, received_tag):
        raise ValueError("TLP tag does not match")
    return data.hex()


def _keyset(entry, what):
    """Validate and canonicalize one key set ``{k_set, rx, tx}``.

    The id is an unsigned byte-sized identifier and the rx/tx keys are each
    exactly 32 raw bytes.  Receive and send key material inside one set must
    differ.
    """
    if not isinstance(entry, dict) or set(entry) != KEYSET_FIELDS:
        raise ValueError("%s must be an object with exactly k_set, rx and tx" % what)
    identifier = _whole(entry["k_set"], "key set id", 0, MAX_KEY_SET_ID)
    rx = _hex_bytes(entry["rx"], "%s rx key" % what, KEY_LEN)
    tx = _hex_bytes(entry["tx"], "%s tx key" % what, KEY_LEN)
    if rx == tx:
        raise ValueError("%s: receive and send keys must not be identical" % what)
    return {"k_set": identifier, "rx": rx.hex(), "tx": tx.hex()}


def check_ratchet(previous, current):
    """Validate one adjacent key-set ratchet step.

    Key-set ids must be strictly increasing (an equal or smaller id, including
    a reused number, is rejected) and no key material (neither rx nor tx, in
    either role) may be shared between the two adjacent sets.  The normalized
    current key set is returned.
    """
    before = _keyset(previous, "previous key set")
    after = _keyset(current, "next key set")
    if after["k_set"] <= before["k_set"]:
        raise ValueError("key set ids must be strictly increasing and must never be reused")
    previous_material = {before["rx"], before["tx"]}
    if after["rx"] in previous_material or after["tx"] in previous_material:
        raise ValueError("key material must not be reused between adjacent key sets")
    return after


def open_stream(spec):
    """Create a fresh IDE stream session at the ``requested`` stage."""
    if not isinstance(spec, dict) or set(spec) != SPEC_KEYS:
        raise ValueError("IDE stream specification must contain exactly the fields %s"
                         % ", ".join(sorted(SPEC_KEYS)))
    if not isinstance(spec["keysets"], (list, tuple)) or not spec["keysets"]:
        raise ValueError("an IDE stream needs at least one key set")
    if not isinstance(spec["tpls"], (list, tuple)) or not spec["tpls"]:
        raise ValueError("an IDE stream needs at least one TLP")
    return {
        "stage": "requested",
        "spec": copy.deepcopy(spec),
        "keysets": None,
        "aggr_size": None,
        "sealed": None,
        "aggregates": None,
        "payloads": None,
        "verified": False,
    }


def _live_session(session):
    if not isinstance(session, dict) or session.get("stage") not in STAGES:
        raise ValueError("session must be a live IDE stream")
    if not isinstance(session.get("spec"), dict):
        raise ValueError("session is missing its stream specification")


def advance_stream(session, stage, payload=None):
    """Advance a session by exactly one stage and return the new session.

    Jumping ahead, going back and re-submitting the current stage all raise
    ``ValueError``.  All work happens on a deep copy, so the caller's session
    is untouched whether the transition succeeds or fails.
    """
    _live_session(session)
    if not isinstance(stage, str) or stage not in STAGES:
        raise ValueError("unknown stream stage: %r" % (stage,))

    current_index = STAGES.index(session["stage"])
    target_index = STAGES.index(stage)
    if target_index != current_index + 1:
        raise ValueError("IDE stream stages advance exactly one step at a time")
    if payload is not None:
        raise ValueError("the %s stage takes no payload" % stage)

    state = copy.deepcopy(session)
    spec = state["spec"]

    if stage == "configured":
        # Article 1/2/5 input validation for the whole specification.
        parse_pcrc(spec["pcrc"])
        _whole(spec["stream_id"], "stream id", 0, MAX_STREAM_ID)
        aggr_size = _whole(spec["aggr_size"], "aggregation size", 1, MAX_AGGR)
        tpls = spec["tpls"]
        if not isinstance(tpls, (list, tuple)) or not tpls:
            raise ValueError("an IDE stream needs at least one TLP")
        if len(tpls) % aggr_size != 0:
            raise ValueError("the TLP count must be an exact multiple of the "
                             "aggregation size")
        parsed_keysets = [_keyset(entry, "key set") for entry in spec["keysets"]]
        identifiers = [entry["k_set"] for entry in parsed_keysets]
        if len(set(identifiers)) != len(identifiers):
            raise ValueError("key set ids must be unique; a number may not be reused")
        state["keysets"] = {entry["k_set"]: entry for entry in parsed_keysets}
        state["aggr_size"] = aggr_size

    elif stage == "keyed":
        # Install the key sets in id order and verify every adjacent ratchet
        # step (strictly increasing ids, no shared key material).
        ordered = [state["keysets"][key] for key in sorted(state["keysets"])]
        for before, after in zip(ordered, ordered[1:]):
            check_ratchet(before, after)
        state["keysets"] = {entry["k_set"]: entry for entry in ordered}

    elif stage == "sealed":
        sealed = []
        for index, entry in enumerate(spec["tpls"]):
            if not isinstance(entry, dict) or set(entry) != TLP_ENTRY_FIELDS:
                raise ValueError("each TLP entry needs exactly counter, payload "
                                 "and k_set")
            counter = _whole(entry["counter"], "TLP counter", 1, MAX_COUNTER)
            if counter != index + 1:
                raise ValueError("packet counters must start at one and increase "
                                 "consecutively")
            key_id = _whole(entry["k_set"], "key set id", 0, MAX_KEY_SET_ID)
            key_set = state["keysets"].get(key_id)
            if key_set is None:
                raise ValueError("TLP references unknown key set %d" % key_id)
            tlp = seal_tlp(
                key_set["tx"],
                spec["pcrc"],
                spec["stream_id"],
                counter,
                entry["payload"],
            )
            sealed.append(dict(tlp, k_set=key_set["k_set"]))
        state["sealed"] = sealed

        # One aggregate tag per fixed-size batch, keyed with the first packet's
        # key-set rx key over the first packet's IV and the raw batch plaintexts.
        aggregates = []
        size = state["aggr_size"]
        for offset in range(0, len(sealed), size):
            batch = sealed[offset:offset + size]
            batch_payloads = [
                item["payload"] for item in spec["tpls"][offset:offset + size]
            ]
            first_key_set = state["keysets"][batch[0]["k_set"]]
            aggregates.append(
                aggr_hash(first_key_set["rx"], batch[0]["iv"], batch_payloads)
            )
        state["aggregates"] = aggregates

    else:  # stage == "verified"
        if state["sealed"] is None or state["aggregates"] is None:
            raise ValueError("the stream must be sealed before verification")

        # Article 4 for every packet: IV/counter match, decrypt, tag check.
        payloads = []
        for index, tlp in enumerate(state["sealed"]):
            if not isinstance(tlp, dict):
                raise ValueError("each sealed TLP must be an object")
            counter = _whole(tlp.get("counter"), "TLP counter", 1, MAX_COUNTER)
            if counter != index + 1:
                raise ValueError("packet counters must start at one and increase "
                                 "consecutively")
            key_id = _whole(tlp.get("k_set"), "key set id", 0, MAX_KEY_SET_ID)
            key_set = state["keysets"].get(key_id)
            if key_set is None:
                raise ValueError("sealed TLP references an unknown key set")
            payloads.append(
                open_tlp(key_set["tx"], spec["pcrc"], spec["stream_id"], tlp)
            )
        state["payloads"] = payloads

        # Article 5/7: recompute every aggregate tag from the verified
        # plaintexts on each verification pass and compare it with the stored
        # tag using a constant-time fixed-length comparison.
        size = state["aggr_size"]
        for batch_index, offset in enumerate(range(0, len(payloads), size)):
            batch = payloads[offset:offset + size]
            first = state["sealed"][offset]
            key_set = state["keysets"][first["k_set"]]
            recomputed = bytes.fromhex(
                aggr_hash(key_set["rx"], first["iv"], batch)
            )
            stored = _hex_bytes(
                state["aggregates"][batch_index], "aggregate tag", TAG_LEN
            )
            if not hmac.compare_digest(recomputed, stored):
                raise ValueError("aggregate MAC does not cover the batch plaintexts")

        state["verified"] = True

    state["stage"] = stage
    return state


def verify_stream(spec):
    """Run the whole requested -> configured -> keyed -> sealed -> verified
    pipeline in one call and return the verification summary.

    The pipeline is deterministic: the same specification always yields the
    same result and the caller's specification is never modified.
    """
    session = open_stream(spec)
    session = advance_stream(session, "configured")
    session = advance_stream(session, "keyed")
    session = advance_stream(session, "sealed")
    session = advance_stream(session, "verified")
    return {
        "verified": True,
        "stream_id": session["spec"]["stream_id"],
        "tpls": len(session["sealed"]),
        "key_sets": len(session["keysets"]),
        "payloads": list(session["payloads"]),
    }
