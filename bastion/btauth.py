"""btauth/1 wire format, implemented from the official Bittensor docs.

Normative source (checked 2026-12-24):
https://www.bittensor.com/docs/guides/signed-requests

Verified facts encoded here:
- Headers: X-Bittensor-Version=1, X-Bittensor-Hotkey (sender ss58),
  X-Bittensor-Receiver (receiver ss58, optional on the wire but servers
  reject unbound requests by default), X-Bittensor-Nonce (unix time in
  nanoseconds, decimal string), X-Bittensor-Crypto (ed25519 / hashed /
  hashed-ed25519; omitted entirely for sr25519), X-Bittensor-Signature
  (0x + lowercase hex).
- Signed payload: exactly eight UTF-8 lines joined by "\\n", no trailing
  newline: btauth/1, scheme, uppercase method, request target (path+?query,
  percent-encoded, exactly as sent), sha256(raw body) lowercase hex, nonce,
  sender ss58, receiver ss58 or "-" if unbound.
- Verification order: shape -> receiver -> freshness (nonce within
  max_age=10s past, allowed_skew=2s future by default) -> signature ->
  replay ((hotkey, nonce) single-use within the window).
- sr25519 uses the substrate signing context; ed25519 is plain RFC 8032.

What Bastion does NOT do: sr25519 signing/verification and hashed schemes
need substrate tooling; Bastion ships a pure-Python ed25519 implementation
(RFC 8032) so it can sign probes with an ephemeral *test* identity and
verify the official ed25519 golden vector with zero dependencies. It never
asks for, or touches, a production hotkey seed.
"""
from __future__ import annotations

import hashlib

PROTOCOL = "btauth/1"
VERSION = "1"
NO_RECEIVER = "-"
DEFAULT_MAX_AGE_S = 10
DEFAULT_ALLOWED_SKEW_S = 2
SCHEMES = ("sr25519", "ed25519", "hashed", "hashed-ed25519")

HEADER_VERSION = "X-Bittensor-Version"
HEADER_HOTKEY = "X-Bittensor-Hotkey"
HEADER_RECEIVER = "X-Bittensor-Receiver"
HEADER_NONCE = "X-Bittensor-Nonce"
HEADER_CRYPTO = "X-Bittensor-Crypto"
HEADER_SIGNATURE = "X-Bittensor-Signature"


def build_payload(*, scheme: str, method: str, target: str, body: bytes,
                  nonce: int | str, sender_ss58: str,
                  receiver_ss58: str | None) -> bytes:
    """The exact eight-line signed payload from the official spec."""
    if scheme not in SCHEMES:
        raise ValueError(f"unknown btauth/1 scheme: {scheme!r}")
    lines = [
        PROTOCOL,
        scheme,
        method.upper(),
        target,
        hashlib.sha256(body).hexdigest(),
        str(nonce),
        sender_ss58,
        receiver_ss58 if receiver_ss58 else NO_RECEIVER,
    ]
    return "\n".join(lines).encode("utf-8")


def signed_headers(*, scheme: str, sender_ss58: str,
                   receiver_ss58: str | None, nonce: int | str,
                   signature: bytes) -> dict:
    headers = {
        HEADER_VERSION: VERSION,
        HEADER_HOTKEY: sender_ss58,
        HEADER_NONCE: str(nonce),
        HEADER_SIGNATURE: "0x" + signature.hex(),
    }
    if receiver_ss58:
        headers[HEADER_RECEIVER] = receiver_ss58
    if scheme != "sr25519":  # omitted entirely for sr25519, per spec
        headers[HEADER_CRYPTO] = scheme
    return headers


# --------------------------------------------------------------------------
# SS58 (generic prefix 42) encode/decode — enough for hotkey addresses.
# --------------------------------------------------------------------------
_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _b58encode(raw: bytes) -> str:
    n = int.from_bytes(raw, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = _B58[r] + out
    pad = len(raw) - len(raw.lstrip(b"\x00"))
    return "1" * pad + out


def _b58decode(text: str) -> bytes:
    n = 0
    for ch in text:
        n = n * 58 + _B58.index(ch)
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    pad = len(text) - len(text.lstrip("1"))
    return b"\x00" * pad + raw


def ss58_encode(public_key: bytes, prefix: int = 42) -> str:
    if len(public_key) != 32:
        raise ValueError("ss58 public key must be 32 bytes")
    if prefix < 64:
        head = bytes([prefix])
    else:  # two-byte prefix form
        head = bytes([((prefix & 0xFC) >> 2) | 0x40,
                      (prefix >> 8) | ((prefix & 0x03) << 6)])
    checksum = hashlib.blake2b(b"SS58PRE" + head + public_key, digest_size=64).digest()[:2]
    return _b58encode(head + public_key + checksum)


def ss58_decode(address: str) -> bytes:
    """Return the 32-byte public key; raise ValueError on bad checksum."""
    raw = _b58decode(address)
    if len(raw) not in (35, 36):
        raise ValueError("invalid ss58 length")
    head, key, checksum = raw[:-34], raw[-34:-2], raw[-2:]
    expect = hashlib.blake2b(b"SS58PRE" + head + key, digest_size=64).digest()[:2]
    if checksum != expect:
        raise ValueError("invalid ss58 checksum")
    return key


# --------------------------------------------------------------------------
# Pure-Python ed25519 (RFC 8032). Slow but dependency-free; fine for the
# handful of probe signatures an audit makes. NOT for production hotkeys.
# --------------------------------------------------------------------------
_Q = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _Q - 2, _Q)) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_D * y * y + 1, _Q - 2, _Q) % _Q
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q != 0:
        x = (x * _I) % _Q
    if x % 2 != 0:
        x = _Q - x
    return x


_BY = (4 * pow(5, _Q - 2, _Q)) % _Q
_B = None  # set after _to_ext is defined


def _to_ext(p):
    x, y = p
    return x, y, 1, x * y % _Q


def _edwards(p, q):
    # Extended twisted-Edwards addition (a = -1), no inversions.
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = (y1 - x1) * (y2 - x2) % _Q
    b = (y1 + x1) * (y2 + x2) % _Q
    c = 2 * _D * t1 * t2 % _Q
    d = 2 * z1 * z2 % _Q
    e, f, g, h = b - a, d - c, d + c, b + a
    return e * f % _Q, g * h % _Q, f * g % _Q, e * h % _Q


def _scalarmult(p, e: int):
    q = (0, 1, 1, 0)
    addend = p
    while e:
        if e & 1:
            q = _edwards(q, addend)
        addend = _edwards(addend, addend)
        e >>= 1
    return q


def _encode_point(p) -> bytes:
    x, y, z, _t = p
    zinv = pow(z, _Q - 2, _Q)
    x, y = x * zinv % _Q, y * zinv % _Q
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    return bytes(sum(bits[i * 8 + j] << j for j in range(8))
                 for i in range(32))


def _decode_point(raw: bytes):
    y = int.from_bytes(raw, "little") & ((1 << 255) - 1)
    sign = (raw[31] >> 7) & 1
    x = _xrecover(y)
    if x & 1 != sign:
        x = _Q - x
    return _to_ext((x, y))


_B = _to_ext((_xrecover(_BY), _BY))


def _hint(raw: bytes) -> int:
    return int.from_bytes(hashlib.sha512(raw).digest(), "little")


def ed25519_public_key(seed: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("ed25519 seed must be 32 bytes")
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return _encode_point(_scalarmult(_B, a))


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    public = _encode_point(_scalarmult(_B, a))
    r = _hint(h[32:] + message) % _L
    r_point = _encode_point(_scalarmult(_B, r))
    s = (r + _hint(r_point + public + message) * a) % _L
    return r_point + s.to_bytes(32, "little")


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    if len(public_key) != 32 or len(signature) != 64:
        return False
    try:
        r_point = _decode_point(signature[:32])
        a_point = _decode_point(public_key)
    except Exception:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    h = _hint(signature[:32] + public_key + message)
    lhs = _scalarmult(_B, s)
    rhs = _edwards(r_point, _scalarmult(a_point, h))
    return (lhs[0] * rhs[2] - rhs[0] * lhs[2]) % _Q == 0 and \
        (lhs[1] * rhs[2] - rhs[1] * lhs[2]) % _Q == 0


class TestIdentity:
    """Ephemeral ed25519 identity Bastion signs probes with.

    Configure your *staging* endpoint to trust this hotkey, run the audit,
    then remove the trust. Bastion never needs your production hotkey.
    """

    scheme = "ed25519"

    def __init__(self, seed: bytes):
        self._seed = seed
        self.public_key = ed25519_public_key(seed)
        self.ss58 = ss58_encode(self.public_key)

    @classmethod
    def ephemeral(cls) -> "TestIdentity":
        import os
        return cls(os.urandom(32))

    def sign_headers(self, *, method: str, target: str, body: bytes,
                     receiver_ss58: str | None, nonce_ns: int) -> dict:
        payload = build_payload(
            scheme=self.scheme, method=method, target=target, body=body,
            nonce=nonce_ns, sender_ss58=self.ss58,
            receiver_ss58=receiver_ss58)
        signature = ed25519_sign(self._seed, payload)
        return signed_headers(
            scheme=self.scheme, sender_ss58=self.ss58,
            receiver_ss58=receiver_ss58, nonce=nonce_ns,
            signature=signature)


# Official golden vectors from the docs page above (fixtures //Alice -> //Bob,
# nonce 1752076800000000000, body {"prompt": "hello"}, POST /generate?stream=false).
GOLDEN = {
    "nonce": 1752076800000000000,
    "body": b'{"prompt": "hello"}',
    "body_sha256": "341c57448e531310fbbe83f44cea2a5e838bd9e8a6b82b269f01d0dbbc23c3cc",
    "method": "POST",
    "target": "/generate?stream=false",
    "receiver_sr25519": "5FHneW46xGXgs5mUiveU4sbTyGBzmstUspZC92UhjJM694ty",
    "sender_sr25519": "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY",
    "sender_ed25519": "5FA9nQDVg267DEd8m1ZypXLBnvN7SFxYwV7ndqSYGiN9TTpu",
    "ed25519_signature": (
        "0x1a6b631988bf1f7ea093ab9d5acf61f05c316d0b0e428b24b487b75a5f6ee0e"
        "1a56a26918fdf871b6cf09437e6588023a4ce423cf622621b2a7feee17612f704"),
}
