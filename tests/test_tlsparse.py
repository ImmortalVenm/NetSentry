"""Tests for SNI extraction: TLS record, QUIC Initial (RFC 9001 vectors + round trip)."""
import os, random, struct, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from netsentry import tlsparse as T
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def client_hello(host: str, pad_ext=0, sni_last=False) -> bytes:
    name = host.encode()
    sni = struct.pack("!HH", 0, len(name) + 5) + struct.pack("!HBH", len(name) + 3, 0, len(name)) + name
    filler = struct.pack("!HH", 0x0015, pad_ext) + b"\x00" * pad_ext  # padding ext
    alpn = struct.pack("!HH", 16, 5) + b"\x00\x03\x02h3"
    exts = (filler + alpn + sni) if sni_last else (sni + alpn + filler)
    body = b"\x03\x03" + os.urandom(32) + b"\x20" + os.urandom(32) + struct.pack("!H", 4) + b"\x13\x01\x13\x02" + b"\x01\x00"
    body += struct.pack("!H", len(exts)) + exts
    return b"\x01" + len(body).to_bytes(3, "big") + body


def varint(v):
    if v < 64: return bytes([v])
    if v < 16384: return struct.pack("!H", v | 0x4000)
    return struct.pack("!I", v | 0x80000000)


def quic_initial(dcid: bytes, frames: list, pn=0) -> bytes:
    key, iv, hp = T.quic_client_keys(dcid)
    plain = b"".join(b"\x06" + varint(off) + varint(len(d)) + d for off, d in frames)
    plain += b"\x00" * max(0, 1162 - len(plain))  # pad like real clients
    pn_bytes = pn.to_bytes(4, "big")
    first = 0xC0 | 0x03  # long header, Initial, 4-byte PN
    length = len(pn_bytes) + len(plain) + 16
    hdr = bytes([first]) + struct.pack("!I", 1) + bytes([len(dcid)]) + dcid + b"\x00" + varint(0) + varint(length)
    pn_off = len(hdr)
    header = hdr + pn_bytes
    nonce = (int.from_bytes(iv, "big") ^ pn).to_bytes(12, "big")
    ct = AESGCM(key).encrypt(nonce, plain, header)
    pkt = bytearray(header + ct)
    sample = bytes(pkt[pn_off + 4:pn_off + 20])
    enc = Cipher(algorithms.AES(hp), modes.ECB()).encryptor()
    mask = enc.update(sample) + enc.finalize()
    pkt[0] ^= mask[0] & 0x0F
    for i in range(4):
        pkt[pn_off + i] ^= mask[1 + i]
    return bytes(pkt)


def test_rfc9001_keys():
    key, iv, hp = T.quic_client_keys(bytes.fromhex("8394c8f03e515708"))
    assert key.hex() == "1f369613dd76d5467730efcbe3b1a22d"
    assert iv.hex() == "fa044b2f42a3fd3b46fb255c"
    assert hp.hex() == "9f50449e04a0e810283a1e9933adedd2"


def test_tls_record():
    hs = client_hello("api.telegra.ph")
    rec = b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs
    assert T.sni_from_tls_record(rec) == "api.telegra.ph"
    assert T.sni_from_tls_record(b"GET / HTTP/1.1\r\n") is None
    assert T.sni_from_tls_record(rec[:30]) is None  # truncated -> None, no crash


def test_quic_single_packet():
    dcid = os.urandom(8)
    t = T.QuicSniTracker()
    assert t.feed(quic_initial(dcid, [(0, client_hello("www.youtube.com"))])) == "www.youtube.com"


def test_quic_split_shuffled_two_packets():
    # Chrome-style: big ClientHello (post-quantum key share), SNI near the end,
    # CRYPTO frames shuffled and split over two Initial packets.
    hs = client_hello("guard7.barnfabric.click", pad_ext=1500, sni_last=True)
    dcid = os.urandom(8)
    cuts = sorted(random.sample(range(10, len(hs) - 10), 5))
    pieces, prev = [], 0
    for c in cuts + [len(hs)]:
        pieces.append((prev, hs[prev:c])); prev = c
    random.shuffle(pieces)
    t = T.QuicSniTracker()
    r1 = t.feed(quic_initial(dcid, pieces[:3], pn=0))
    r2 = t.feed(quic_initial(dcid, pieces[3:], pn=1))
    assert r1 is None and r2 == "guard7.barnfabric.click"


def test_garbage_is_safe():
    t = T.QuicSniTracker()
    for _ in range(200):
        assert t.feed(bytes([0xC3]) + os.urandom(random.randint(0, 1300))) is None


if __name__ == "__main__":
    for n, f in list(globals().items()):
        if n.startswith("test_"):
            f(); print("PASS", n)
