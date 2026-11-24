"""Extract the server name (SNI) an app asks for, from the first packet of a
TLS (TCP) or QUIC/HTTP3 (UDP) connection - even when the app used encrypted
DNS (DoH) so no DNS answer was visible.

* TLS over TCP: the ClientHello is sent in clear text; we parse the
  server_name extension.
* QUIC v1 (RFC 9000/9001): the ClientHello is inside an Initial packet whose
  keys are derived from the public Destination Connection ID, so any
  observer can decrypt it (this is by design). Chrome/Edge often split the
  ClientHello across two Initial packets and shuffle CRYPTO frames, so we
  reassemble by connection ID. Requires the `cryptography` package; without
  it QUIC is still labelled, just without a name.

Encrypted Client Hello (ECH) hides the real name; then the outer (public)
name is reported, which is the honest best anyone can do passively.
"""
from __future__ import annotations

import struct
import time

try:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
    from cryptography.hazmat.primitives import hmac as _hmac
    HAVE_CRYPTO = True
except Exception:  # pragma: no cover
    HAVE_CRYPTO = False

QUIC_V1 = 0x00000001
QUIC_V1_SALT = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")


# ------------------------------------------------------------------ TLS ClientHello
def parse_client_hello(hs: bytes) -> str | None:
    """hs = TLS Handshake message (type 0x01 ...). Returns SNI hostname or None."""
    try:
        if len(hs) < 4 or hs[0] != 0x01:
            return None
        p = 4 + 2 + 32  # header, legacy_version, random
        sid_len = hs[p]
        p += 1 + sid_len
        cs_len = struct.unpack("!H", hs[p:p + 2])[0]
        p += 2 + cs_len
        comp_len = hs[p]
        p += 1 + comp_len
        ext_total = struct.unpack("!H", hs[p:p + 2])[0]
        p += 2
        end = min(p + ext_total, len(hs))
        while p + 4 <= end:
            etype, elen = struct.unpack("!HH", hs[p:p + 4])
            p += 4
            if etype == 0 and p + elen <= len(hs):  # server_name
                q = p + 2  # server_name_list length
                while q + 3 <= p + elen:
                    ntype, nlen = hs[q], struct.unpack("!H", hs[q + 1:q + 3])[0]
                    q += 3
                    if ntype == 0:
                        name = hs[q:q + nlen].decode("ascii", "strict").lower()
                        return name if _valid_host(name) else None
                    q += nlen
                return None
            p += elen
    except Exception:
        return None
    return None


def _valid_host(n: str) -> bool:
    return 0 < len(n) <= 253 and all(c.isalnum() or c in "-._" for c in n) and "." in n


def sni_from_tls_record(payload: bytes) -> str | None:
    """payload = TCP payload starting with a TLS record (0x16 0x03 ..)."""
    if len(payload) < 9 or payload[0] != 0x16 or payload[1] != 0x03:
        return None
    rec_len = struct.unpack("!H", payload[3:5])[0]
    return parse_client_hello(payload[5:5 + rec_len])


# ------------------------------------------------------------------ QUIC
def _varint(b: bytes, p: int):
    first = b[p]
    ln = 1 << (first >> 6)
    v = first & 0x3F
    for i in range(1, ln):
        v = (v << 8) | b[p + i]
    return v, p + ln


def _hkdf_extract(salt, ikm):
    h = _hmac.HMAC(salt, hashes.SHA256())
    h.update(ikm)
    return h.finalize()


def _expand_label(secret, label: str, length: int):
    full = b"tls13 " + label.encode()
    info = struct.pack("!H", length) + bytes([len(full)]) + full + b"\x00"
    return HKDFExpand(hashes.SHA256(), length, info).derive(secret)


def quic_client_keys(dcid: bytes):
    """RFC 9001 section 5.2 - returns (key, iv, hp) for the client Initial."""
    initial = _hkdf_extract(QUIC_V1_SALT, dcid)
    client = _expand_label(initial, "client in", 32)
    return _expand_label(client, "quic key", 16), _expand_label(client, "quic iv", 12), _expand_label(client, "quic hp", 16)


def is_quic_long_header(payload: bytes) -> bool:
    return len(payload) > 7 and payload[0] & 0xC0 == 0xC0


def decrypt_quic_initial(payload: bytes):
    """Return (dcid, list[(offset, data)] of CRYPTO frames) or None."""
    if not HAVE_CRYPTO or not is_quic_long_header(payload):
        return None
    try:
        first = payload[0]
        version = struct.unpack("!I", payload[1:5])[0]
        if version != QUIC_V1 or (first & 0x30) >> 4 != 0:  # Initial packet type = 0
            return None
        p = 5
        dlen = payload[p]
        dcid = payload[p + 1:p + 1 + dlen]
        p += 1 + dlen
        slen = payload[p]
        p += 1 + slen
        tok_len, p = _varint(payload, p)
        p += tok_len
        length, p = _varint(payload, p)
        pn_offset = p
        key, iv, hp = quic_client_keys(dcid)
        sample = payload[pn_offset + 4:pn_offset + 20]
        if len(sample) < 16:
            return None
        enc = Cipher(algorithms.AES(hp), modes.ECB()).encryptor()
        mask = enc.update(sample) + enc.finalize()
        first_u = first ^ (mask[0] & 0x0F)
        pn_len = (first_u & 0x03) + 1
        pn_bytes = bytes(payload[pn_offset + i] ^ mask[1 + i] for i in range(pn_len))
        pn = int.from_bytes(pn_bytes, "big")
        header = bytes([first_u]) + payload[1:pn_offset] + pn_bytes
        ct = payload[pn_offset + pn_len:pn_offset + length]
        nonce = (int.from_bytes(iv, "big") ^ pn).to_bytes(12, "big")
        plain = AESGCM(key).decrypt(nonce, ct, header)
    except Exception:
        return None
    frames = []
    q = 0
    try:
        while q < len(plain):
            ftype = plain[q]
            if ftype == 0x00:  # PADDING
                q += 1
            elif ftype == 0x01:  # PING
                q += 1
            elif ftype == 0x06:  # CRYPTO
                off, q = _varint(plain, q + 1)
                ln, q = _varint(plain, q)
                frames.append((off, plain[q:q + ln]))
                q += ln
            elif ftype in (0x02, 0x03):  # ACK (rare in client Initial) - stop parsing
                break
            else:
                break
    except Exception:
        pass
    return dcid, frames


class QuicSniTracker:
    """Reassembles CRYPTO data across Initial packets keyed by DCID."""

    def __init__(self, max_entries=512, ttl=10.0):
        self.buf: dict[bytes, dict] = {}
        self.max_entries, self.ttl = max_entries, ttl

    def feed(self, payload: bytes) -> str | None:
        r = decrypt_quic_initial(payload)
        if not r:
            return None
        dcid, frames = r
        if not frames:
            return None
        now = time.time()
        if len(self.buf) > self.max_entries:
            for k in [k for k, v in self.buf.items() if now - v["t"] > self.ttl] or list(self.buf)[: self.max_entries // 2]:
                self.buf.pop(k, None)
        e = self.buf.setdefault(dcid, {"t": now, "data": bytearray(), "have": bytearray()})
        for off, chunk in frames:
            end = off + len(chunk)
            if end > 16384:  # a ClientHello is never this large
                continue
            if end > len(e["data"]):
                e["data"].extend(b"\x00" * (end - len(e["data"])))
                e["have"].extend(b"\x00" * (end - len(e["have"])))
            e["data"][off:end] = chunk
            e["have"][off:end] = b"\x01" * len(chunk)
        # contiguous prefix from offset 0 (frames may arrive shuffled/overlapping)
        n = e["have"].find(b"\x00")
        n = len(e["have"]) if n == -1 else n
        if n < 4:
            return None
        sni = parse_client_hello(bytes(e["data"][:n]))
        if sni:
            self.buf.pop(dcid, None)
        return sni
