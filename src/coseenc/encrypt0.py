"""Single recipient COSE encryption with a shared key.

A token is tag 16 wrapped around three elements: the protected header bytes,
the unprotected header map and the sealed payload.  The algorithm identifier is
mandatory in the protected bucket and forbidden in the other one, the partial
initialisation vector sits in exactly one bucket and must be eight bytes long.
The content is sealed with AES-CCM in the sixteen byte block, eight byte tag
profile, and the structure that is authenticated also covers any caller
supplied external data.
"""

from __future__ import annotations

import hashlib

TAG_ENCRYPT0 = 16
ALGORITHM = 10
ALG_LABEL = 1
CRIT_LABEL = 2
IV_LABEL = 5
TAG_LENGTH = 8
IV_LENGTH = 8
FIXED_PREFIX = b"\x00\x00\x00\x00\x01"
EXTERNAL_MAX = 1 << 16

ALGORITHMS = (10,)

# --- a small AES-128 core ---------------------------------------------------


def _gmul(left, right):
    result = 0
    for _ in range(8):
        if right & 1:
            result ^= left
        high = left & 0x80
        left = (left << 1) & 0xFF
        if high:
            left ^= 0x1B
        right >>= 1
    return result


def _build_sbox():
    sbox = [0] * 256
    for value in range(256):
        inverse = 0
        if value:
            for candidate in range(1, 256):
                if _gmul(value, candidate) == 1:
                    inverse = candidate
                    break
        mixed = inverse
        for shift in (1, 2, 3, 4):
            mixed ^= ((inverse << shift) | (inverse >> (8 - shift))) & 0xFF
        sbox[value] = mixed ^ 0x63
    return tuple(sbox)


_SBOX = _build_sbox()
_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _expand_key(key):
    if len(key) != 16:
        raise ValueError("key must be sixteen bytes")
    words = [list(key[4 * index:4 * index + 4]) for index in range(4)]
    for index in range(4, 44):
        temp = list(words[index - 1])
        if index % 4 == 0:
            temp = temp[1:] + temp[:1]
            temp = [_SBOX[byte] for byte in temp]
            temp[0] ^= _RCON[index // 4 - 1]
        words.append([words[index - 4][position] ^ temp[position] for position in range(4)])
    return [sum(words[4 * rnd:4 * rnd + 4], []) for rnd in range(11)]


def _encrypt_block(schedule, block):
    state = list(block)
    for index in range(16):
        state[index] ^= schedule[0][index]
    for rnd in range(1, 10):
        state = [_SBOX[byte] for byte in state]
        original = list(state)
        for row in range(1, 4):
            for column in range(4):
                state[row + 4 * column] = original[row + 4 * ((column + row) % 4)]
        for column in range(4):
            base = 4 * column
            a0, a1, a2, a3 = state[base:base + 4]
            state[base] = _gmul(a0, 2) ^ _gmul(a1, 3) ^ a2 ^ a3
            state[base + 1] = a0 ^ _gmul(a1, 2) ^ _gmul(a2, 3) ^ a3
            state[base + 2] = a0 ^ a1 ^ _gmul(a2, 2) ^ _gmul(a3, 3)
            state[base + 3] = _gmul(a0, 3) ^ a1 ^ a2 ^ _gmul(a3, 2)
        for index in range(16):
            state[index] ^= schedule[rnd][index]
    state = [_SBOX[byte] for byte in state]
    original = list(state)
    for row in range(1, 4):
        for column in range(4):
            state[row + 4 * column] = original[row + 4 * ((column + row) % 4)]
    for index in range(16):
        state[index] ^= schedule[-1][index]
    return bytes(state)


def _xor(left, right):
    return bytes(a ^ b for a, b in zip(left, right))


# --- CBOR subset ------------------------------------------------------------


class Tagged:
    """A CBOR tag with its payload."""

    __slots__ = ("number", "value")

    def __init__(self, number, value):
        self.number = number
        self.value = value

    def __eq__(self, other):
        return (
            isinstance(other, Tagged)
            and self.number == other.number
            and self.value == other.value
        )

    def __repr__(self):
        return "Tagged(%r, %r)" % (self.number, self.value)


def _head(major, value):
    if value < 24:
        return bytes([(major << 5) | value])
    if value < 0x100:
        return bytes([(major << 5) | 24, value])
    if value < 0x10000:
        return bytes([(major << 5) | 25]) + value.to_bytes(2, "big")
    return bytes([(major << 5) | 26]) + value.to_bytes(4, "big")


def _length(info, data, offset):
    if info < 24:
        return info, offset
    sizes = {24: 1, 25: 2, 26: 4}
    size = sizes.get(info)
    if size is None:
        raise ValueError("reserved or indefinite length")
    end = offset + size
    if end > len(data):
        raise ValueError("truncated head")
    value = int.from_bytes(data[offset:end], "big")
    floor = {1: 24, 2: 0x100, 4: 0x10000}[size]
    if value < floor:
        raise ValueError("length is not minimally encoded")
    return value, end


def _decode(data, offset):
    if offset >= len(data):
        raise ValueError("truncated value")
    initial = data[offset]
    offset += 1
    major = initial >> 5
    info = initial & 0x1F
    if info == 31:
        raise ValueError("indefinite length is not allowed")
    length, offset = _length(info, data, offset)
    if major == 0:
        return length, offset
    if major == 1:
        return -1 - length, offset
    if major == 2:
        if offset + length > len(data):
            raise ValueError("truncated byte string")
        return bytes(data[offset:offset + length]), offset + length
    if major == 3:
        if offset + length > len(data):
            raise ValueError("truncated text string")
        try:
            return data[offset:offset + length].decode("utf-8"), offset + length
        except UnicodeDecodeError as exc:
            raise ValueError("text string is not utf-8") from exc
    if major == 4:
        items = []
        for _ in range(length):
            item, offset = _decode(data, offset)
            items.append(item)
        return items, offset
    if major == 5:
        pairs = {}
        seen = set()
        for _ in range(length):
            key, offset = _decode(data, offset)
            value, offset = _decode(data, offset)
            try:
                if key in seen:
                    raise ValueError("duplicate map key")
                seen.add(key)
            except TypeError as exc:
                raise ValueError("map key is not a scalar") from exc
            pairs[key] = value
        return pairs, offset
    if major == 6:
        inner, offset = _decode(data, offset)
        return Tagged(length, inner), offset
    if info == 20:
        return False, offset
    if info == 21:
        return True, offset
    if info in (22, 23):
        return None, offset
    raise ValueError("simple values and floats are not allowed")


def decode_cbor(data):
    """Decode one definite, minimally encoded CBOR value."""
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError("input must be bytes")
    value, offset = _decode(bytes(data), 0)
    if offset != len(data):
        raise ValueError("trailing bytes after CBOR value")
    return value


def encode_cbor(value):
    """Encode one value in the deterministic form."""
    if value is True:
        return b"\xf5"
    if value is False:
        return b"\xf4"
    if value is None:
        return b"\xf6"
    if isinstance(value, Tagged):
        return _head(6, value.number) + encode_cbor(value.value)
    if isinstance(value, int):
        return _head(0, value) if value >= 0 else _head(1, -1 - value)
    if isinstance(value, (bytes, bytearray)):
        return _head(2, len(value)) + bytes(value)
    if isinstance(value, str):
        raw = value.encode("utf-8")
        return _head(3, len(raw)) + raw
    if isinstance(value, (list, tuple)):
        return _head(4, len(value)) + b"".join(encode_cbor(item) for item in value)
    if isinstance(value, dict):
        encoded = sorted(
            ((encode_cbor(key), encode_cbor(item)) for key, item in value.items()),
            key=lambda pair: pair[0],
        )
        return _head(5, len(encoded)) + b"".join(key + item for key, item in encoded)
    raise ValueError("value is not encodable")


# --- AES-CCM ---------------------------------------------------------------


def _ccm_mac(schedule, nonce, plaintext, aad, tag_length):
    width = 15 - len(nonce)
    flags = (0x40 if aad else 0) | (((tag_length - 2) // 2) << 3) | (width - 1)
    data = bytes([flags]) + nonce + len(plaintext).to_bytes(width, "big")
    if aad:
        size = len(aad)
        if size < 0xFF00:
            data += size.to_bytes(2, "big") + aad
        else:
            data += b"\xff\xfe" + size.to_bytes(4, "big") + aad
        data += bytes((-len(data)) % 16)
    data += plaintext + bytes((-len(plaintext)) % 16)
    state = bytes(16)
    for index in range(0, len(data), 16):
        state = _encrypt_block(schedule, _xor(state, data[index:index + 16]))
    return state[:tag_length]


def _ccm_stream(schedule, nonce, length):
    width = 15 - len(nonce)
    blocks = []
    counter = 0
    while len(b"".join(blocks)) < length:
        counter += 1
        blocks.append(_encrypt_block(schedule, bytes([width - 1]) + nonce
                                     + counter.to_bytes(width, "big")))
    return b"".join(blocks)[:length]


def _ccm_tag(schedule, nonce, plaintext, aad, tag_length):
    width = 15 - len(nonce)
    mac = _ccm_mac(schedule, nonce, plaintext, aad, tag_length)
    mask = _encrypt_block(schedule, bytes([width - 1]) + nonce + bytes(width))
    return _xor(mac, mask[:tag_length])


def aes_ccm_seal(key, nonce, plaintext, aad=b"", tag_length=TAG_LENGTH):
    """Encrypt and authenticate one message."""
    if not isinstance(key, (bytes, bytearray)) or len(key) != 16:
        raise ValueError("key must be sixteen bytes")
    if not isinstance(nonce, (bytes, bytearray)) or len(nonce) != 13:
        raise ValueError("nonce must be thirteen bytes")
    if not isinstance(plaintext, (bytes, bytearray)):
        raise ValueError("plaintext must be bytes")
    if not isinstance(aad, (bytes, bytearray)):
        raise ValueError("additional data must be bytes")
    if tag_length not in (4, 6, 8, 10, 12, 14, 16):
        raise ValueError("tag length is not supported")
    if len(plaintext) >= (1 << (8 * (15 - len(nonce)))):
        raise ValueError("message is too long for the nonce width")
    schedule = _expand_key(bytes(key))
    stream = _ccm_stream(schedule, bytes(nonce), len(plaintext))
    sealed = _xor(bytes(plaintext), stream)
    tag = _ccm_tag(schedule, bytes(nonce), bytes(plaintext), bytes(aad), tag_length)
    return sealed + tag


def aes_ccm_open(key, nonce, sealed, aad=b"", tag_length=TAG_LENGTH):
    """Verify and decrypt one message."""
    if not isinstance(key, (bytes, bytearray)) or len(key) != 16:
        raise ValueError("key must be sixteen bytes")
    if not isinstance(nonce, (bytes, bytearray)) or len(nonce) != 13:
        raise ValueError("nonce must be thirteen bytes")
    if not isinstance(sealed, (bytes, bytearray)) or len(sealed) < tag_length:
        raise ValueError("sealed message is too short")
    if tag_length not in (4, 6, 8, 10, 12, 14, 16):
        raise ValueError("tag length is not supported")
    sealed = bytes(sealed)
    body, tag = sealed[:-tag_length], sealed[-tag_length:]
    schedule = _expand_key(bytes(key))
    stream = _ccm_stream(schedule, bytes(nonce), len(body))
    plaintext = _xor(body, stream)
    expected = _ccm_tag(schedule, bytes(nonce), plaintext, bytes(aad), tag_length)
    if not _constant_equal(expected, tag):
        raise ValueError("authentication tag does not match")
    return plaintext


def _constant_equal(left, right):
    if len(left) != len(right):
        return False
    difference = 0
    for a, b in zip(left, right):
        difference |= a ^ b
    return difference == 0


# --- COSE structure --------------------------------------------------------


def _bad(reason):
    return {"ok": False, "reason": reason}


def _no(reason):
    return {"ok": False, "reason": reason, "plaintext": None, "protected": None,
            "digest": None}


def nonce_for(partial_iv):
    """Build the thirteen byte nonce from the partial initialisation vector."""
    if not isinstance(partial_iv, (bytes, bytearray)):
        raise ValueError("partial iv must be eight bytes")
    if len(partial_iv) != IV_LENGTH:
        raise ValueError("partial iv must be exactly eight bytes")
    return FIXED_PREFIX + bytes(partial_iv)


def check_header(header, policy):
    """Apply the algorithm and critical rules to one header map."""
    if not isinstance(header, dict):
        raise ValueError("header must be a mapping")
    if not isinstance(policy, dict):
        raise ValueError("policy must be a mapping")
    algorithm = header.get(ALG_LABEL)
    if isinstance(algorithm, bool) or not isinstance(algorithm, int):
        return _bad("alg")
    allowed = policy.get("algs", ALGORITHMS)
    if not isinstance(allowed, (list, tuple)) or not allowed:
        raise ValueError("policy algs must be a non-empty sequence")
    if algorithm not in allowed:
        return _bad("alg")
    crit = header.get(CRIT_LABEL)
    if crit is not None and crit != []:
        return _bad("crit")
    return {"ok": True, "reason": None}


def _aad(protected, external):
    return encode_cbor(["Encrypt0", bytes(protected), bytes(external)])


def encrypt0(plaintext, protected, unprotected, key, external_aad=b""):
    """Seal one plaintext into a COSE_Encrypt0 token."""
    if not isinstance(protected, dict) or not protected:
        raise ValueError("protected header must be a non-empty mapping")
    if not isinstance(unprotected, dict):
        raise ValueError("unprotected header must be a mapping")
    if ALG_LABEL not in protected:
        raise ValueError("algorithm must be integrity protected")
    if ALG_LABEL in unprotected:
        raise ValueError("algorithm must not appear twice")
    if IV_LABEL in protected and IV_LABEL in unprotected:
        raise ValueError("partial iv must not appear twice")
    if len(external_aad) > EXTERNAL_MAX:
        raise ValueError("external data is too long")
    iv = unprotected.get(IV_LABEL, protected.get(IV_LABEL))
    nonce = nonce_for(iv)
    protected_bytes = encode_cbor(protected)
    token_aad = _aad(protected_bytes, external_aad)
    sealed = aes_ccm_seal(key, nonce, plaintext, token_aad)
    return encode_cbor(Tagged(TAG_ENCRYPT0, [protected_bytes, unprotected, sealed]))


def _unpack(token):
    outer = decode_cbor(token)
    if not isinstance(outer, Tagged) or outer.number != TAG_ENCRYPT0:
        raise ValueError("token must be wrapped in tag 16")
    structure = outer.value
    if not isinstance(structure, list) or len(structure) != 3:
        raise ValueError("structure must hold three elements")
    protected_bytes, unprotected, sealed = structure
    if not isinstance(protected_bytes, (bytes, bytearray)):
        raise ValueError("protected header must be bytes")
    if not isinstance(unprotected, dict):
        raise ValueError("unprotected header must be a map")
    if not isinstance(sealed, (bytes, bytearray)):
        raise ValueError("payload must be bytes")
    if not protected_bytes:
        raise ValueError("protected header must not be empty")
    protected = decode_cbor(bytes(protected_bytes))
    if not isinstance(protected, dict):
        raise ValueError("protected header must decode to a map")
    return bytes(protected_bytes), protected, dict(unprotected), bytes(sealed)


class _Rejection(Exception):
    """Internal signal carrying the first failing pipeline stage."""

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def _evaluate(token, policy, key, external_aad=b""):
    """Run the fixed acceptance pipeline.

    Stages run in the mandated order: shell shape, algorithm position,
    algorithm value/extensions, nonce, then decrypt-and-authenticate.  An
    earlier stage failure raises ``_Rejection`` and no later stage (in
    particular no decryption) is reached.  On success returns the parsed
    components and the verified plaintext.
    """
    if not isinstance(policy, dict):
        raise ValueError("policy must be a mapping")

    # Stage 1: shell — tag 16 plus exactly three correctly typed segments.
    try:
        protected_bytes, protected, unprotected, sealed = _unpack(token)
    except ValueError as exc:
        raise _Rejection("shape") from exc

    # Stage 2: algorithm position — the label must live in the protected
    # bucket and must never appear in the unprotected one (either the
    # unprotected-only or the duplicated case is a header error).
    if ALG_LABEL in unprotected:
        raise _Rejection("header")

    # Stage 3: algorithm value and extensions — integer whitelisted alg,
    # missing alg rejected, crit restricted to the empty list.  An empty
    # protected map fails here because the algorithm is absent.
    header = check_header(protected, policy)
    if not header["ok"]:
        raise _Rejection(header["reason"])

    # Stage 4: nonce — exactly one IV, eight bytes long.
    if IV_LABEL in protected and IV_LABEL in unprotected:
        raise _Rejection("nonce")
    iv = unprotected.get(IV_LABEL, protected.get(IV_LABEL))
    if not isinstance(iv, (bytes, bytearray)) or len(iv) != IV_LENGTH:
        raise _Rejection("nonce")

    # Stage 5: decrypt and authenticate over protected bytes, payload and
    # the caller supplied external data.
    try:
        plaintext = aes_ccm_open(
            key, nonce_for(iv), sealed, _aad(protected_bytes, external_aad)
        )
    except ValueError as exc:
        raise _Rejection("auth") from exc

    return protected_bytes, protected, unprotected, bytes(plaintext)


def decrypt0(token, key, external_aad=b""):
    """Open one token and report the payload and its digest.

    Strict entry point: every rule violation raises ``ValueError``.
    """
    try:
        _protected_bytes, protected, unprotected, plaintext = _evaluate(
            token, {"algs": ALGORITHMS}, key, external_aad
        )
    except _Rejection as exc:
        raise ValueError("token rejected: %s" % exc.reason) from exc
    return {
        "protected": protected,
        "unprotected": unprotected,
        "plaintext": plaintext,
        "digest": hashlib.sha256(plaintext).hexdigest()[:32],
    }


def validate(token, policy, key, external_aad=b""):
    """Run the acceptance pipeline and report the first failing stage.

    Every rejection returns the same field set with empty plaintext,
    protected header and digest; policy and key are never modified.
    """
    try:
        _protected_bytes, protected, _unprotected, plaintext = _evaluate(
            token, policy, key, external_aad
        )
    except _Rejection as exc:
        return _no(exc.reason)
    return {
        "ok": True,
        "reason": None,
        "plaintext": plaintext,
        "protected": protected,
        "digest": hashlib.sha256(plaintext).hexdigest()[:32],
    }