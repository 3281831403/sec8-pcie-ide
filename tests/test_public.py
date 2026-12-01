"""Public contract tests for PCIe IDE streams."""

from __future__ import annotations

import hashlib

import pytest

from pcieide import (
    advance_stream,
    aggr_hash,
    build_iv,
    check_ratchet,
    open_stream,
    open_tlp,
    parse_pcrc,
    seal_tlp,
    verify_stream,
)

PCRC = "0123456789abcdef"
SID = 0x0102
KS1 = {"k_set": 1, "rx": "aa" * 32, "tx": "bb" * 32}
KS2 = {"k_set": 2, "rx": "cc" * 32, "tx": "dd" * 32}


def make_spec():
    return {
        "pcrc": PCRC,
        "stream_id": SID,
        "keysets": [dict(KS1), dict(KS2)],
        "tpls": [
            {"counter": 1, "payload": "deadbeef", "k_set": 1},
            {"counter": 2, "payload": "cafebabe", "k_set": 1},
            {"counter": 3, "payload": "0102", "k_set": 2},
            {"counter": 4, "payload": "0304", "k_set": 2},
        ],
        "aggr_size": 2,
    }


def test_pcrc_and_iv_layout() -> None:
    assert parse_pcrc(PCRC) == PCRC
    assert build_iv(PCRC, SID, 1) == PCRC + "0102" + "000000000001"
    assert build_iv(PCRC, 0, 0xFFFFFFFFFFFF) == PCRC + "0000" + "ffffffffffff"
    for bad in ("00" * 8, "0123", "AA" * 8, ""):
        with pytest.raises(ValueError):
            parse_pcrc(bad)
    with pytest.raises(ValueError):
        build_iv(PCRC, 0x10000, 1)
    with pytest.raises(ValueError):
        build_iv(PCRC, SID, 0)


def test_sealing_and_opening_round_trip() -> None:
    sealed = seal_tlp(KS1["tx"], PCRC, SID, 1, "deadbeef")
    iv = PCRC + "0102" + "000000000001"
    assert sealed["iv"] == iv
    expected = hashlib.sha256(
        bytes.fromhex(KS1["tx"])
        + bytes.fromhex(iv)
        + (1).to_bytes(6, "big")
        + bytes.fromhex("deadbeef")
    ).hexdigest()[:32]
    assert sealed["tag"] == expected
    assert open_tlp(KS1["tx"], PCRC, SID, sealed) == "deadbeef"
    with pytest.raises(ValueError):
        open_tlp(KS1["rx"], PCRC, SID, sealed)
    with pytest.raises(ValueError):
        open_tlp(KS1["tx"], PCRC, SID, {**sealed, "iv": PCRC + "0102" + "000000000002"})
    with pytest.raises(ValueError):
        open_tlp(KS1["tx"], PCRC, SID, {**sealed, "tag": "00" * 16})


def test_aggregate_macs_cover_every_payload() -> None:
    iv = build_iv(PCRC, SID, 1)
    expected = hashlib.sha256(
        bytes.fromhex(KS1["rx"])
        + bytes.fromhex(iv)
        + bytes.fromhex("deadbeef")
        + bytes.fromhex("cafebabe")
    ).hexdigest()[:32]
    assert aggr_hash(KS1["rx"], iv, ["deadbeef", "cafebabe"]) == expected
    with pytest.raises(ValueError):
        aggr_hash(KS1["rx"], iv, [])
    with pytest.raises(ValueError):
        aggr_hash(KS1["rx"], iv, ["aa"] * 9)
    with pytest.raises(ValueError):
        aggr_hash(KS1["rx"], "00", ["aa"])


def test_key_sets_ratchet_forward() -> None:
    assert check_ratchet(KS1, KS2)["k_set"] == 2
    with pytest.raises(ValueError):
        check_ratchet(KS1, KS1)
    with pytest.raises(ValueError):
        check_ratchet(KS2, KS1)
    with pytest.raises(ValueError):
        check_ratchet(KS1, {"k_set": 2, "rx": KS1["rx"], "tx": "ee" * 32})
    with pytest.raises(ValueError):
        check_ratchet(KS1, {"k_set": 2, "rx": "ee" * 32, "tx": "ee" * 32})


def test_stream_pipeline_is_ordered_and_atomic() -> None:
    spec = make_spec()
    session = open_stream(spec)
    with pytest.raises(ValueError):
        advance_stream(session, "keyed")
    configured = advance_stream(session, "configured")
    with pytest.raises(ValueError):
        advance_stream(configured, "sealed")
    keyed = advance_stream(configured, "keyed")
    sealed = advance_stream(keyed, "sealed")
    assert len(sealed["sealed"]) == 4
    assert len(sealed["aggregates"]) == 2
    verified = advance_stream(sealed, "verified")
    assert verified["payloads"] == ["deadbeef", "cafebabe", "0102", "0304"]
    assert session["stage"] == "requested"
    assert session["keysets"] is None
    result = verify_stream(spec)
    assert result["verified"] is True
    assert result["tpls"] == 4
    assert result["key_sets"] == 2
    assert result["payloads"] == ["deadbeef", "cafebabe", "0102", "0304"]
    zero = make_spec()
    zero["pcrc"] = "00" * 8
    with pytest.raises(ValueError):
        verify_stream(zero)
    odd = make_spec()
    odd["tpls"] = odd["tpls"][:3]
    with pytest.raises(ValueError):
        verify_stream(odd)