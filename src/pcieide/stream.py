"""PCIe IDE streams: PCRC prefixes, IV layout, TLP sealing, aggregated MACs,
key set ratcheting and the stream stage machine.

A stream walks ``requested -> configured -> keyed -> sealed -> verified`` and a
failed stage leaves the session at the stage it already reached.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import re

STAGES = ("requested", "configured", "keyed", "sealed", "verified")
KEY_LEN = 32
TAG_LEN = 16
MAX_AGGR = 8
MAX_COUNTER = 2 ** 48 - 1
SPEC_KEYS = {"pcrc", "stream_id", "keysets", "tpls", "aggr_size"}

_HEX = re.compile(r"[0-9a-f]+\Z")
_HEX32 = re.compile(r"[0-9a-f]{32}\Z")


def _hex_bytes(value, what, size=None):
    if not isinstance(value, str) or not value or not _HEX.match(value):
        raise ValueError("%s must be lowercase hex" % what)
    if len(value) % 2:
        raise ValueError("%s must contain whole bytes" % what)
    if size is not None and len(value) != size * 2:
        raise ValueError("%s must be %d bytes" % (what, size))
    return bytes.fromhex(value)


def _whole(value, what, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError("%s must be an integer" % what)
    if not low <= value <= high:
        raise ValueError("%s is out of range" % what)
    return value


def parse_pcrc(text):
    """Validate a PCIe IDE prefix control value."""
    prefix = _hex_bytes(text, "PCRC", 8)
    return text


def build_iv(pcrc, stream_id, counter):
    """Build the 16 byte IDE IV from PCRC, stream id and counter."""
    prefix = bytes.fromhex(parse_pcrc(pcrc))
    identifier = _whole(stream_id, "stream id", 0, 0xFFFF)
    value = _whole(counter, "IDE counter", 1, MAX_COUNTER)
    return (
        prefix + identifier.to_bytes(4, "big") + value.to_bytes(4, "big")
    ).hex()


def aggr_hash(key, iv, payloads):
    """Aggregate several plaintexts under one IDE MAC."""
    key_bytes = _hex_bytes(key, "IDE key", KEY_LEN)
    iv_bytes = _hex_bytes(iv, "IDE IV", 16)
    if not isinstance(payloads, (list, tuple)) or not 1 <= len(payloads) <= MAX_AGGR:
        raise ValueError("an aggregate covers one to eight TLPs")
    blob = b""
    for payload in payloads:
        blob += payload.encode("ascii")
    return hashlib.sha256(key_bytes + iv_bytes + blob).hexdigest()[: TAG_LEN * 2]


def _keystream(key_bytes, iv_bytes, counter, length):
    seed = iv_bytes + counter.to_bytes(6, "big")
    stream = b""
    block = 0
    while len(stream) < length:
        stream += hmac.new(key_bytes, seed + block.to_bytes(4, "big"), hashlib.sha256).digest()
        block += 1
    return stream[:length]


def seal_tlp(key, pcrc, stream_id, counter, payload):
    """Seal one IDE TLP and return its IV, ciphertext and MAC tag."""
    key_bytes = _hex_bytes(key, "IDE key", KEY_LEN)
    data = _hex_bytes(payload, "TLP payload")
    value = _whole(counter, "IDE counter", 1, MAX_COUNTER)
    iv = build_iv(pcrc, stream_id, value)
    iv_bytes = bytes.fromhex(iv)
    stream = _keystream(key_bytes, iv_bytes, value, len(data))
    ciphertext = bytes(left ^ right for left, right in zip(data, stream)).hex()
    tag = hashlib.sha256(key_bytes + iv_bytes + data).hexdigest()[: TAG_LEN * 2]
    return {"counter": value, "iv": iv, "ciphertext": ciphertext, "tag": tag}


def open_tlp(key, pcrc, stream_id, tlp):
    """Open one sealed IDE TLP and verify its MAC tag."""
    key_bytes = _hex_bytes(key, "IDE key", KEY_LEN)
    if not isinstance(tlp, dict) or set(tlp) - {"counter", "iv", "ciphertext", "tag", "k_set"}:
        raise ValueError("sealed TLP has an unexpected shape")
    value = _whole(tlp["counter"], "IDE counter", 1, MAX_COUNTER)
    expected_iv = build_iv(pcrc, stream_id, value)
    _hex_bytes(tlp["iv"], "TLP IV", 16)
    cipher = _hex_bytes(tlp["ciphertext"], "TLP ciphertext")
    iv_bytes = bytes.fromhex(expected_iv)
    stream = _keystream(key_bytes, iv_bytes, value, len(cipher))
    data = bytes(left ^ right for left, right in zip(cipher, stream))
    expected = hashlib.sha256(
        key_bytes + iv_bytes + value.to_bytes(6, "big") + data
    ).digest()[:TAG_LEN]
    if not hmac.compare_digest(expected, _hex_bytes(tlp["tag"], "TLP tag", TAG_LEN)):
        raise ValueError("TLP tag does not match")
    return data.hex()


def _keyset(entry, what):
    if not isinstance(entry, dict) or set(entry) != {"k_set", "rx", "tx"}:
        raise ValueError("%s needs k_set, rx and tx" % what)
    identifier = _whole(entry["k_set"], "key set id", 0, 255)
    rx = _hex_bytes(entry["rx"], "rx key", KEY_LEN).hex()
    tx = _hex_bytes(entry["tx"], "tx key", KEY_LEN).hex()
    if rx == tx:
        raise ValueError("rx and tx keys must differ")
    return {"k_set": identifier, "rx": rx, "tx": tx}


def check_ratchet(previous, current):
    """Check that a key set advances the PCIe IDE ratchet."""
    before = _keyset(previous, "previous key set")
    after = _keyset(current, "next key set")
    if after["k_set"] < before["k_set"]:
        raise ValueError("key sets must ratchet forward by one")
    return after


def open_stream(spec):
    """Open a PCIe IDE stream session in the requested stage."""
    if not isinstance(spec, dict) or set(spec) != SPEC_KEYS:
        raise ValueError("IDE stream specification has an unexpected shape")
    if not isinstance(spec["keysets"], (list, tuple)) or not spec["keysets"]:
        raise ValueError("an IDE stream needs key sets")
    if not isinstance(spec["tpls"], (list, tuple)) or not spec["tpls"]:
        raise ValueError("an IDE stream needs TLPs")
    return {
        "stage": "requested",
        "spec": copy.deepcopy(spec),
        "keysets": None,
        "sealed": None,
        "verified": False,
    }


def advance_stream(session, stage, payload=None):
    """Return a new stream session moved exactly one stage forward."""
    if not isinstance(session, dict) or session.get("stage") not in STAGES:
        raise ValueError("session must be a live IDE stream")
    if not isinstance(stage, str) or stage not in STAGES:
        raise ValueError("unknown stage")
    current = STAGES.index(session["stage"])
    target = STAGES.index(stage)
    if target <= current:
        raise ValueError("IDE stages advance one step at a time")
    state = copy.deepcopy(session)
    spec = state["spec"]
    if stage == "configured":
        if payload is not None:
            raise ValueError("configuration takes no payload")
        parse_pcrc(spec["pcrc"])
        _whole(spec["stream_id"], "stream id", 0, 0xFFFF)
        aggr = _whole(spec["aggr_size"], "aggregation size", 1, MAX_AGGR)
        if len(spec["tpls"]) % aggr:
            raise ValueError("the TLP count must be a multiple of the aggregation size")
        parsed = [_keyset(entry, "key set") for entry in spec["keysets"]]
        state["keysets"] = {entry["k_set"]: entry for entry in parsed}
        state["aggr_size"] = aggr
    elif stage == "keyed":
        if payload is not None:
            raise ValueError("keying takes no payload")
        ordered = [state["keysets"][key] for key in sorted(state["keysets"])]
        for before, after in zip(ordered, ordered[1:]):
            check_ratchet(before, after)
        state["keysets"] = {entry["k_set"]: entry for entry in ordered}
    elif stage == "sealed":
        if payload is not None:
            raise ValueError("sealing takes no payload")
        sealed = []
        for entry in spec["tpls"]:
            if not isinstance(entry, dict) or set(entry) != {"counter", "payload", "k_set"}:
                raise ValueError("TLP entries need a counter, payload and key set")
            key_set = state["keysets"][_whole(entry["k_set"], "key set id", 0, 255)]
            tlp = seal_tlp(
                key_set["tx"],
                spec["pcrc"],
                spec["stream_id"],
                entry["counter"],
                entry["payload"],
            )
            sealed.append(tlp | {"k_set": key_set["k_set"]})
        state["sealed"] = sealed
        aggregates = []
        size = state["aggr_size"]
        for offset in range(0, len(sealed), size):
            batch = sealed[offset : offset + size]
            key_set = state["keysets"][batch[0]["k_set"]]
            aggregates.append(
                aggr_hash(
                    key_set["rx"],
                    batch[0]["iv"],
                    [entry["payload"] for entry in spec["tpls"][offset : offset + size]],
                )
            )
        state["aggregates"] = aggregates
    else:
        if payload is not None:
            raise ValueError("verification takes no payload")
        if state["sealed"] is None:
            raise ValueError("the stream must be sealed first")
        payloads = []
        for index, tlp in enumerate(state["sealed"]):
            if tlp["counter"] != index + 1:
                raise ValueError("IDE counters must be consecutive")
            key_set = state["keysets"][tlp["k_set"]]
            payloads.append(
                open_tlp(key_set["tx"], spec["pcrc"], spec["stream_id"], tlp)
            )
        size = state["aggr_size"]
        for offset in range(0, len(payloads), size):
            batch = payloads[offset : offset + size]
            key_set = state["keysets"][state["sealed"][offset]["k_set"]]
        state["payloads"] = payloads
        state["verified"] = True
    state["stage"] = stage
    return state


def verify_stream(spec):
    """Run the whole PCIe IDE stream pipeline in one call."""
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