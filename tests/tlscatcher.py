"""A local TLS + HTTP/2 server that records what a client's handshake looks like.

It reads the ClientHello before TLS takes the socket over, completes the handshake with a certificate
of its own, and records the client's HTTP/2 connection frames and each request's headers in wire
order. The fields and the JA3, JA4 and Akamai strings are computed exactly as in the captures under
camoureq/fingerprints.
"""

from __future__ import annotations

import datetime
import hashlib
import socket
import ssl
import struct
import tempfile
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from hpack import Decoder, Encoder

GREASE = {0x0A0A + 0x1010 * i for i in range(16)}
TLS_VERSIONS = {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10"}
PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
# Answers a request, given its headers, with a status, extra headers and a body.
Responder = Callable[[list[list[str]]], tuple[int, list[tuple[str, str]], bytes]]


def _u16(b: bytes) -> list[int]:
    return [struct.unpack(">H", b[i:i + 2])[0] for i in range(0, len(b) - 1, 2)]


def parse_client_hello(data: bytes) -> dict[str, Any]:
    """The fields of a ClientHello handshake message (starting at its 4-byte header)."""
    p = 4
    legacy_version = struct.unpack(">H", data[p:p + 2])[0]
    p += 2 + 32
    p += 1 + data[p]
    n = struct.unpack(">H", data[p:p + 2])[0]
    ciphers = _u16(data[p + 2:p + 2 + n])
    p += 2 + n
    compression = list(data[p + 1:p + 1 + data[p]])
    p += 1 + data[p]
    end = p + 2 + struct.unpack(">H", data[p:p + 2])[0]
    p += 2
    exts: list[tuple[int, bytes]] = []
    while p + 4 <= end:
        etype, elen = struct.unpack(">HH", data[p:p + 4])
        exts.append((etype, data[p + 4:p + 4 + elen]))
        p += 4 + elen
    out: dict[str, Any] = {
        "legacy_version": legacy_version,
        "ciphers": ciphers,
        "compression": compression,
        "extensions": [e for e, _ in exts],
        "extension_lengths": {str(e): len(b) for e, b in exts},
    }
    for etype, body in exts:
        if etype == 0x000A:
            out["groups"] = _u16(body[2:])
        elif etype == 0x000B:
            out["point_formats"] = list(body[1:1 + body[0]])
        elif etype == 0x000D:
            out["sig_algs"] = _u16(body[2:])
        elif etype == 0x0010:
            alpn, q = [], 2
            while q < len(body):
                alpn.append(body[q + 1:q + 1 + body[q]].decode())
                q += 1 + body[q]
            out["alpn"] = alpn
        elif etype == 0x002B:
            out["supported_versions"] = _u16(body[1:])
        elif etype == 0x0033:
            shares, q = [], 2
            while q + 4 <= len(body):
                g, n = struct.unpack(">HH", body[q:q + 4])
                shares.append({"group": g, "len": n})
                q += 4 + n
            out["key_shares"] = shares
        elif etype == 0x002D:
            out["psk_modes"] = list(body[1:])
        elif etype == 0x001C:
            out["record_size_limit"] = struct.unpack(">H", body[:2])[0]
        elif etype == 0x0022:
            out["delegated_credentials"] = _u16(body[2:])
        elif etype == 0x001B:
            out["cert_compression"] = _u16(body[1:])
        elif etype == 0xFE0D:
            out["ech_len"] = len(body)
    out["ja3"] = ",".join([
        str(legacy_version),
        "-".join(str(c) for c in ciphers if c not in GREASE),
        "-".join(str(e) for e, _ in exts if e not in GREASE),
        "-".join(str(g) for g in out.get("groups", []) if g not in GREASE),
        "-".join(str(f) for f in out.get("point_formats", [])),
    ])
    out["ja3_hash"] = hashlib.md5(out["ja3"].encode()).hexdigest()
    out["ja4"] = ja4(out)
    return out


def ja4(h: dict[str, Any]) -> str:
    versions = [v for v in h.get("supported_versions", []) if v not in GREASE] or [h["legacy_version"]]
    ciphers = [c for c in h["ciphers"] if c not in GREASE]
    exts = [e for e in h["extensions"] if e not in GREASE]
    alpn = (h.get("alpn") or [""])[0]
    a = (f"t{TLS_VERSIONS.get(max(versions), '00')}{'d' if 0 in exts else 'i'}"
         f"{min(len(ciphers), 99):02d}{min(len(exts), 99):02d}{(alpn[0] + alpn[-1]) if alpn else '00'}")
    b = hashlib.sha256(",".join(f"{c:04x}" for c in sorted(ciphers)).encode()).hexdigest()[:12]
    e_str = ",".join(f"{e:04x}" for e in sorted(x for x in exts if x not in (0x0000, 0x0010)))
    sig_algs = [s for s in h.get("sig_algs", []) if s not in GREASE]
    if sig_algs:
        e_str += "_" + ",".join(f"{s:04x}" for s in sig_algs)
    c = hashlib.sha256(e_str.encode()).hexdigest()[:12]
    return f"{a}_{b}_{c}"


def akamai(frames: list[dict[str, Any]], headers: list[list[str]]) -> str:
    settings = next(f["settings"] for f in frames if f["type"] == "SETTINGS")
    window = next((str(f["increment"]) for f in frames if f["type"] == "WINDOW_UPDATE"), "00")
    pseudo = ",".join(k[1] for k, _ in headers if k.startswith(":"))
    return "|".join([";".join(f"{i}:{v}" for i, v in settings), window, "0", pseudo])


def _prefixed_int(data: bytes, p: int, bits: int) -> tuple[int, int]:
    """An integer in the low `bits` of data[p] and the bytes after it (RFC 7541, section 5.1)."""
    mask = (1 << bits) - 1
    value, p = data[p] & mask, p + 1
    if value == mask:
        shift = 0
        while True:
            value += (data[p] & 0x7F) << shift
            shift, p = shift + 7, p + 1
            if not data[p - 1] & 0x80:
                break
    return value, p


def _string(data: bytes, p: int, bits: int = 7) -> tuple[str, int]:
    """How the string at p is written, "" for Huffman codes and " raw" for plain bytes, and where it ends."""
    huffman = data[p] & 1 << bits
    length, p = _prefixed_int(data, p, bits)
    return "" if huffman else " raw", p + length


def hpack_representations(block: bytes) -> list[str]:
    """How each field of an HTTP/2 header block is written (RFC 7541, section 6): the kind, the table
    index of the field or its name, and "raw" for a string without Huffman codes."""
    out, p = [], 0
    while p < len(block):
        first = block[p]
        if first & 0x80:
            index, p = _prefixed_int(block, p, 7)
            out.append(f"indexed {index}")
            continue
        if first & 0xE0 == 0x20:
            size, p = _prefixed_int(block, p, 5)
            out.append(f"table size {size}")  # an instruction before the fields, not one of them
            continue
        name, p = _prefixed_int(block, p, 6 if first & 0x40 else 4)
        written = f"name {name}"
        if name == 0:
            raw, p = _string(block, p)
            written = f"new name{raw}"
        raw, p = _string(block, p)
        out.append(f"{'incremental' if first & 0x40 else 'never' if first & 0x10 else 'without'}, {written}{raw}")
    return out


def qpack_representations(block: bytes) -> list[str]:
    """How each field of an HTTP/3 header block that uses no dynamic table is written (RFC 9204, 4.5)."""
    out, p = [], 2
    while p < len(block):
        first = block[p]
        if first & 0x80:
            index, p = _prefixed_int(block, p, 6)
            out.append(f"indexed {index}")
        elif first & 0x40:
            name, p = _prefixed_int(block, p, 4)
            raw, p = _string(block, p)
            out.append(f"{'never' if first & 0x20 else 'without'}, name {name}{raw}")
        else:
            raw_name, p = _string(block, p, 3)
            raw, p = _string(block, p)
            out.append(f"{'never' if first & 0x10 else 'without'}, new name{raw_name}{raw}")
    return out


def _certificate(directory: Path) -> tuple[Path, Path, Path]:
    """A certificate for localhost, its key, and the authority that signed it: a browser accepts the
    certificate, and so HTTP/3, once it trusts the authority."""
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key, key = (ec.generate_private_key(ec.SECP256R1()) for _ in range(2))
    ca_name, name = (x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, n)]) for n in ("camoureq tests", "localhost"))

    def sign(subject: x509.Name, public: ec.EllipticCurvePublicKey, extension: x509.ExtensionType) -> x509.Certificate:
        return (
            x509.CertificateBuilder().subject_name(subject).issuer_name(ca_name).public_key(public)
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(extension, critical=isinstance(extension, x509.BasicConstraints))
            .sign(ca_key, hashes.SHA256())
        )

    cert = sign(name, key.public_key(), x509.SubjectAlternativeName([x509.DNSName("localhost")]))
    ca = sign(ca_name, ca_key.public_key(), x509.BasicConstraints(ca=True, path_length=0))
    cert_path, key_path, ca_path = (directory / n for n in ("cert.pem", "key.pem", "ca.pem"))
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    ca_path.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    return cert_path, key_path, ca_path


def _peek_hello(sock: socket.socket) -> bytes:
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        buf = sock.recv(1 << 17, socket.MSG_PEEK)
        hs, p = b"", 0
        while p + 5 <= len(buf):
            length = struct.unpack(">H", buf[p + 3:p + 5])[0]
            hs += buf[p + 5:p + 5 + length]
            p += 5 + length
        if len(hs) >= 4 and len(hs) >= 4 + int.from_bytes(hs[1:4], "big"):
            return hs[:4 + int.from_bytes(hs[1:4], "big")]
        time.sleep(0.005)
    raise TimeoutError("no complete ClientHello")


def _read(conn: ssl.SSLSocket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("closed")
        buf += chunk
    return buf


def respond_ok(_: list[list[str]]) -> tuple[int, list[tuple[str, str]], bytes]:
    return 200, [], b"ok"


def _frame(ftype: int, flags: int, stream: int, payload: bytes = b"") -> bytes:
    return struct.pack(">I", len(payload))[1:] + struct.pack(">BBI", ftype, flags, stream) + payload


class TlsCatcher:
    """Serves https://localhost:<port>/ over HTTP/2 and records each connection. With `alt_svc`, each
    response offers HTTP/3 on the same port, for a QuicCatcher listening there. `responder` answers the
    requests; the default answers 200 "ok". `settings` are the server's own, as (identifier, value)."""

    def __init__(self, alt_svc: bool = False, responder: Responder = respond_ok,
                 settings: tuple[tuple[int, int], ...] = ()) -> None:
        self._settings = b"".join(struct.pack(">HI", *s) for s in settings)
        self._dir = tempfile.TemporaryDirectory()
        *self.certificate, self.authority = _certificate(Path(self._dir.name))
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(*self.certificate)
        self.ctx.set_alpn_protocols(["h2"])
        self.connections: list[dict[str, Any]] = []
        self._sock = socket.create_server(("127.0.0.1", 0))
        self.port = self._sock.getsockname()[1]
        self._headers = [("alt-svc", f'h3=":{self.port}"')] if alt_svc else []
        self._responder = responder
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while True:
            try:
                conn, _ = self._sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, raw: socket.socket) -> None:
        raw.settimeout(10)
        hello = _peek_hello(raw)
        rec: dict[str, Any] = {"hello": parse_client_hello(hello), "hello_bytes": hello, "frames": [], "requests": []}
        self.connections.append(rec)
        try:
            tls = self.ctx.wrap_socket(raw, server_side=True)
            if _read(tls, len(PREFACE)) != PREFACE:
                raise ValueError("not HTTP/2")
            tls.sendall(_frame(4, 0, 0, self._settings))
            dec, enc = Decoder(), Encoder()
            dec.max_allowed_table_size = 1 << 16
            block, request = b"", {}
            while True:
                head = _read(tls, 9)
                length, ftype, flags = int.from_bytes(head[:3], "big"), head[3], head[4]
                stream = struct.unpack(">I", head[5:9])[0] & 0x7FFFFFFF
                payload = _read(tls, length)
                if ftype == 4 and not flags & 0x1:
                    rec["frames"].append({"type": "SETTINGS", "stream": stream, "settings": [
                        list(struct.unpack(">HI", payload[i:i + 6])) for i in range(0, len(payload), 6)]})
                    tls.sendall(_frame(4, 0x1, 0))
                elif ftype == 8 and stream == 0:
                    rec["frames"].append({"type": "WINDOW_UPDATE", "stream": 0,
                                          "increment": struct.unpack(">I", payload)[0] & 0x7FFFFFFF})
                elif ftype == 8 and stream == request.get("stream"):
                    request["window_update"] = struct.unpack(">I", payload)[0] & 0x7FFFFFFF
                elif ftype == 1:
                    block, priority = payload, None
                    if flags & 0x20:
                        dep = struct.unpack(">I", block[:4])[0]
                        priority = {"exclusive": bool(dep >> 31), "depends_on": dep & 0x7FFFFFFF,
                                    "weight": block[4] + 1}
                        block = block[5:]
                    request = {"stream": stream, "priority": priority, "header_frames": [length], "body_frames": []}
                    ends = flags & 0x1
                elif ftype == 9:
                    block += payload
                    request["header_frames"].append(length)
                elif ftype == 0:
                    request["body_frames"].append(length)
                    ends = flags & 0x1
                if ftype in (1, 9) and flags & 0x4:
                    headers = [[k.decode(), v.decode()] for k, v in dec.decode(block, raw=True)]
                    request.update(headers=headers, representations=hpack_representations(block),
                                   akamai=akamai(rec["frames"], headers))
                    rec["requests"].append(request)
                if "headers" in request and ftype in (0, 1, 9) and ends:
                    status, extra, answer = self._responder(headers)
                    out = enc.encode([(":status", str(status)), ("content-length", str(len(answer))),
                                      *self._headers, *extra])
                    tls.sendall(_frame(1, 0x4, stream, out) + _frame(0, 0x1, stream, answer))
                elif ftype == 7:
                    return
        except (OSError, ValueError, ssl.SSLError):
            pass
        finally:
            raw.close()

    def close(self) -> None:
        self._sock.close()
        self._dir.cleanup()
