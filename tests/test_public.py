"""Public smoke tests for single recipient COSE encryption."""

from __future__ import annotations

import hashlib

import pytest

from coseenc import (
    Tagged,
    aes_ccm_open,
    aes_ccm_seal,
    check_header,
    decode_cbor,
    decrypt0,
    encode_cbor,
    encrypt0,
    nonce_for,
    validate,
)

KEY = bytes.fromhex("C0C1C2C3C4C5C6C7C8C9CACBCCCDCECF")
IV = bytes.fromhex("0102030405060708")
PROTECTED = {1: 10}
UNPROTECTED = {5: IV}
TOKEN = bytes.fromhex(
    "D08343A1010AA10548010203040506070852A40DDF19990D59819360855FADB0465DB92D"
)


def policy(**overrides):
    value = {"algs": [10]}
    value.update(overrides)
    return value


def test_cbor_subset_is_deterministic():
    assert decode_cbor(encode_cbor({1: 10, "a": b"\x01"})) == {1: 10, "a": b"\x01"}
    assert encode_cbor({10: 1, 2: 2}) == b"\xa2\x02\x02\x0a\x01"
    assert decode_cbor(encode_cbor(Tagged(16, [b"x"]))) == Tagged(16, [b"x"])
    for bad in (b"\xa2\x01\x01\x01\x02", b"\x01\x02", b"\x18\x05", b"\x7f\xff"):
        with pytest.raises(ValueError):
            decode_cbor(bad)


def test_structure_needs_the_tag_and_three_elements():
    assert decrypt0(TOKEN, KEY)["plaintext"] == b"hello cose"
    protected, unprotected, sealed = decode_cbor(TOKEN).value
    assert unprotected == UNPROTECTED
    bare = encode_cbor([protected, unprotected, sealed])
    with pytest.raises(ValueError):
        decrypt0(bare, KEY)
    with pytest.raises(ValueError):
        decrypt0(encode_cbor(Tagged(16, [protected, UNPROTECTED])), KEY)
    with pytest.raises(ValueError):
        decrypt0(encode_cbor(Tagged(16, [protected, UNPROTECTED, sealed, b"\x00"])), KEY)
    doubled = encode_cbor(Tagged(16, [protected, {1: 10, 5: IV}, sealed]))
    assert validate(doubled, policy(), KEY)["reason"] == "header"


def test_header_rules():
    assert check_header({1: 10}, policy())["ok"] is True
    assert check_header({1: -7}, policy())["reason"] == "alg"
    assert check_header({}, policy())["reason"] == "alg"
    assert check_header({1: 10, 2: [1]}, policy())["reason"] == "crit"
    assert check_header({1: 10}, policy(algs=[1, 10]))["ok"] is True
    assert validate(
        encode_cbor(Tagged(16, [encode_cbor({1: 3}), UNPROTECTED, b"\x00" * 16])),
        policy(),
        KEY,
    )["reason"] == "alg"


def test_aead_matches_the_reference_vector():
    nonce = bytes.fromhex("00000003020100A0A1A2A3A4A5")
    aad = bytes.fromhex("0001020304050607")
    plain = bytes.fromhex("08090A0B0C0D0E0F101112131415161718191A1B1C1D1E")
    sealed = aes_ccm_seal(KEY, nonce, plain, aad)
    assert sealed.hex().upper() == (
        "588C979A61C663D2F066D0C2C0F989806D5F6B61DAC38417E8D12CFDF926E0"
    )
    assert aes_ccm_open(KEY, nonce, sealed, aad) == plain
    with pytest.raises(ValueError):
        aes_ccm_open(KEY, nonce, sealed, b"\x01")
    damaged = sealed[:-1] + bytes([sealed[-1] ^ 0x01])
    with pytest.raises(ValueError):
        aes_ccm_open(KEY, nonce, damaged, aad)
    assert nonce_for(IV) == b"\x00\x00\x00\x00\x01" + IV


def test_pipeline_binds_the_external_data():
    token = encrypt0(b"payload", PROTECTED, UNPROTECTED, KEY, external_aad=b"ctx")
    result = decrypt0(token, KEY, external_aad=b"ctx")
    assert result["plaintext"] == b"payload"
    assert result["digest"] == hashlib.sha256(b"payload").hexdigest()[:32]
    assert result["protected"] == PROTECTED
    with pytest.raises(ValueError):
        decrypt0(token, KEY, external_aad=b"other")
    assert validate(token, policy(), KEY, external_aad=b"ctx")["ok"] is True
    assert validate(token, policy(), KEY, external_aad=b"other")["reason"] == "auth"
    assert validate(token, policy(), b"\x00" * 16, external_aad=b"ctx")["reason"] == "auth"