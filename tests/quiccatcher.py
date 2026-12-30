"""A local QUIC + HTTP/3 server that records what a client's HTTP/3 handshake looks like.

Each datagram is read before QUIC takes it: the client's Initial packets are decrypted with the keys
every QUIC v1 client derives from its own connection ID (RFC 9001, section 5.2), which gives the
ClientHello and its transport parameters exactly as sent. The connection then completes with
the server's certificate, and the client's HTTP/3 SETTINGS and each request's headers are recorded in
wire order. The ClientHello fields are computed by tlscatcher, as for TCP.
"""

from __future__ import annotations

import asyncio
import struct
import threading
from typing import Any

from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.asyncio.server import QuicServer
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ProtocolNegotiated, QuicEvent, StreamDataReceived
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hmac import HMAC
from tlscatcher import Responder, parse_client_hello, qpack_representations, respond_ok

INITIAL_SALT_V1 = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
QUIC_V1 = 0x00000001
TRANSPORT_PARAMETERS = 0x0039
# Transport parameters whose value is a connection ID or token, different on every connection.
RANDOM_VALUED = {0x0F, 0x10}
# Parameters whose body is a single varint. 0xFF02DE1A is min_ack_delay from the ACK frequency draft,
# which Firefox sends; it is not a reserved (GREASE) identifier, though it has their form.
INTEGER_PARAMETERS = {0x01, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0E, 0x20, 0x2AB2, 0xFF02DE1A}
VERSION_INFORMATION = 0x11


def is_grease(identifier: int) -> bool:
    """A reserved HTTP/3 setting identifier, of the form 31 * N + 33 (RFC 9114, section 7.2.4.1)."""
    return identifier >= 33 and (identifier - 33) % 31 == 0


def versions(value: bytes) -> str:
    """version_information as hex, with a reserved version (0x?a?a?a?a, new on every connection) as
    '?a?a?a?a'."""
    words = [value[i:i + 4] for i in range(0, len(value), 4)]
    return "".join("?a?a?a?a" if all(b & 0x0F == 0x0A for b in w) else w.hex() for w in words)


def varint(data: bytes, p: int) -> tuple[int, int]:
    first = data[p]
    length = 1 << (first >> 6)
    value = first & 0x3F
    for b in data[p + 1:p + length]:
        value = (value << 8) | b
    return value, p + length


def _hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    h = HMAC(salt, hashes.SHA256())
    h.update(ikm)
    return h.finalize()


def _hkdf_expand_label(secret: bytes, label: str, length: int) -> bytes:
    full = b"tls13 " + label.encode()
    info = struct.pack(">HB", length, len(full)) + full + b"\x00"
    out, block, i = b"", b"", 1
    while len(out) < length:
        h = HMAC(secret, hashes.SHA256())
        h.update(block + info + bytes([i]))
        block = h.finalize()
        out += block
        i += 1
    return out[:length]


def client_initial_keys(dcid: bytes) -> tuple[bytes, bytes, bytes]:
    secret = _hkdf_expand_label(_hkdf_extract(INITIAL_SALT_V1, dcid), "client in", 32)
    return (_hkdf_expand_label(secret, "quic key", 16), _hkdf_expand_label(secret, "quic iv", 12),
            _hkdf_expand_label(secret, "quic hp", 16))


def decrypt_initial(datagram: bytes, odcid: bytes) -> dict[str, Any] | None:
    """The first packet of a datagram when it is a client Initial: its header fields and frames.
    `odcid` is the connection ID of the client's first Initial, which keys all of them."""
    first = datagram[0]
    if not first & 0x80 or (first >> 4) & 0x03 != 0:
        return None
    version = struct.unpack(">I", datagram[1:5])[0]
    if version != QUIC_V1:
        return None
    p = 5
    dcid = datagram[p + 1:p + 1 + datagram[p]]
    p += 1 + datagram[p]
    scid = datagram[p + 1:p + 1 + datagram[p]]
    p += 1 + datagram[p]
    token_len, p = varint(datagram, p)
    p += token_len
    length, pn_offset = varint(datagram, p)
    key, iv, hp = client_initial_keys(odcid)
    sample = datagram[pn_offset + 4:pn_offset + 20]
    mask = Cipher(algorithms.AES(hp), modes.ECB()).encryptor().update(sample)
    first ^= mask[0] & 0x0F
    pn_len = (first & 0x03) + 1
    pn_bytes = bytes(b ^ m for b, m in zip(datagram[pn_offset:pn_offset + pn_len], mask[1:1 + pn_len], strict=True))
    header = bytes([first]) + datagram[1:pn_offset] + pn_bytes
    nonce = bytearray(iv)
    for i, b in enumerate(int.from_bytes(pn_bytes, "big").to_bytes(12, "big")):
        nonce[i] ^= b
    payload = AESGCM(key).decrypt(bytes(nonce), datagram[pn_offset + pn_len:pn_offset + length], header)
    frames, crypto, q = [], [], 0
    while q < len(payload):
        ftype, q = varint(payload, q)
        if ftype == 0x00:
            start = q
            while q < len(payload) and payload[q] == 0:
                q += 1
            frames.append({"type": "PADDING", "len": q - start + 1})
        elif ftype == 0x01:
            frames.append({"type": "PING"})
        elif ftype == 0x06:
            offset, q = varint(payload, q)
            n, q = varint(payload, q)
            crypto.append((offset, payload[q:q + n]))
            frames.append({"type": "CRYPTO", "offset": offset, "len": n})
            q += n
        elif ftype in (0x02, 0x03):
            for _ in range(4):
                _, q = varint(payload, q)
            # ACK ranges are not part of a first flight; a later Initial carrying one is not parsed further.
            frames.append({"type": "ACK"})
            break
        else:
            frames.append({"type": f"0x{ftype:x}"})
            break
    return {"dcid": dcid, "scid": scid, "token_len": token_len, "pn_len": pn_len,
            "pn": int.from_bytes(pn_bytes, "big"),
            "packet_len": pn_offset + length, "frames": frames, "crypto": crypto}


def transport_parameters(body: bytes) -> list[list[Any]]:
    """[id, value] pairs in wire order: an integer for numeric parameters, hex for the rest, and the
    length only for the random-valued connection IDs."""
    out: list[list[Any]] = []
    p = 0
    while p < len(body):
        pid, p = varint(body, p)
        n, p = varint(body, p)
        value = body[p:p + n]
        p += n
        if pid in RANDOM_VALUED:
            out.append([pid, f"<{n} bytes>"])
        elif pid in INTEGER_PARAMETERS and n:
            out.append([pid, varint(value, 0)[0]])
        elif pid == VERSION_INFORMATION:
            out.append([pid, versions(value)])
        else:
            out.append([pid, value.hex()])
    return out


def _client_hello(crypto: list[tuple[int, bytes]]) -> bytes | None:
    stream = bytearray()
    for offset, data in sorted(crypto):
        if offset > len(stream):
            return None
        stream[offset:offset + len(data)] = data
    if len(stream) < 4 or len(stream) < 4 + int.from_bytes(stream[1:4], "big"):
        return None
    return bytes(stream[:4 + int.from_bytes(stream[1:4], "big")])


def hello_record(hello: bytes) -> tuple[dict[str, Any], list[list[Any]]]:
    parsed = parse_client_hello(hello)
    p = 4 + 2 + 32
    p += 1 + hello[p]
    p += 2 + struct.unpack(">H", hello[p:p + 2])[0]
    p += 1 + hello[p]
    end = p + 2 + struct.unpack(">H", hello[p:p + 2])[0]
    p += 2
    params: list[list[Any]] = []
    while p + 4 <= end:
        etype, elen = struct.unpack(">HH", hello[p:p + 4])
        if etype == TRANSPORT_PARAMETERS:
            params = transport_parameters(hello[p + 4:p + 4 + elen])
        p += 4 + elen
    return parsed, params


class QuicCatcher:
    """Serves https://localhost:<port>/ over HTTP/3 (UDP) and records each connection.

    `responder` answers each request's headers with a status, extra headers and a body; the default
    answers 200 "ok". Give `port` to share a TCP listener's number, as an Alt-Svc on the same port needs.
    """

    def __init__(self, cert: str, key: str, port: int = 0, responder: Responder = respond_ok) -> None:
        self.connections: list[dict[str, Any]] = []
        self._by_dcid: dict[bytes, dict[str, Any]] = {}
        self._responder = responder
        self._config = QuicConfiguration(is_client=False, alpn_protocols=H3_ALPN, max_datagram_frame_size=65536)
        self._config.load_cert_chain(cert, key)
        self._loop = asyncio.new_event_loop()
        ready = threading.Event()
        threading.Thread(target=self._run, args=(port, ready), daemon=True).start()
        ready.wait(10)

    def _run(self, port: int, ready: threading.Event) -> None:
        asyncio.set_event_loop(self._loop)
        catcher = self

        class Recorder(QuicServer):
            def datagram_received(self, data: bytes | str, addr: Any) -> None:
                if isinstance(data, bytes):
                    catcher._datagram(data)
                super().datagram_received(data, addr)

        class Protocol(QuicConnectionProtocol):
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                super().__init__(*args, **kwargs)
                self._h3: H3Connection | None = None
                self._sent: dict[int, bytes] = {}  # what the client has sent on each stream
                self._record = catcher._by_dcid.get(self._quic.original_destination_connection_id)

            def quic_event_received(self, event: QuicEvent) -> None:
                if isinstance(event, ProtocolNegotiated) and event.alpn_protocol in H3_ALPN:
                    self._h3 = H3Connection(self._quic, enable_webtransport=False)
                if self._h3 is None:
                    return
                if isinstance(event, StreamDataReceived):
                    self._sent[event.stream_id] = self._sent.get(event.stream_id, b"") + event.data
                for h3_event in self._h3.handle_event(event):
                    if self._record is not None and self._h3.received_settings is not None:
                        self._record["settings"] = [
                            ["grease", "grease"] if is_grease(k) else [k, v]
                            for k, v in self._h3.received_settings.items()]
                    if isinstance(h3_event, HeadersReceived):
                        headers = [[k.decode(), v.decode()] for k, v in h3_event.headers]
                        if self._record is not None:
                            sent = self._sent[h3_event.stream_id]
                            length, start = varint(sent, 1)  # after the HEADERS frame's type
                            self._record["requests"].append({
                                "stream": h3_event.stream_id, "headers": headers,
                                "representations": qpack_representations(sent[start:start + length])})
                        status, extra, body = catcher._responder(headers)
                        self._h3.send_headers(h3_event.stream_id, [
                            (b":status", str(status).encode()), (b"content-length", str(len(body)).encode()),
                            *((k.encode(), v.encode()) for k, v in extra)])
                        self._h3.send_data(h3_event.stream_id, body, end_stream=True)
                self.transmit()

        async def start() -> None:
            transport, _ = await self._loop.create_datagram_endpoint(
                lambda: Recorder(configuration=self._config, create_protocol=Protocol),
                local_addr=("127.0.0.1", port))
            self._transport = transport
            self.port = transport.get_extra_info("sockname")[1]
            ready.set()

        self._loop.run_until_complete(start())
        self._loop.run_forever()

    def _datagram(self, data: bytes) -> None:
        if not data[0] & 0x80 or (data[0] >> 4) & 0x03 != 0 or len(data) < 7:
            return
        # The first flight is sent to the connection ID the client chose; once the server has answered,
        # its Initials go to the server's ID and carry nothing this records.
        dcid = data[6:6 + data[5]]
        rec = self._by_dcid.get(dcid)
        try:
            packet = decrypt_initial(data, dcid)
        except InvalidTag:
            return
        if packet is None:
            return
        if rec is None:
            rec = {"odcid": dcid, "datagrams": [], "raw_datagrams": [], "initials": [], "crypto": [], "hello": None,
                   "transport_parameters": None, "settings": None, "requests": []}
            self.connections.append(rec)
            self._by_dcid[dcid] = rec
        if rec["hello"] is not None:
            return
        rec["datagrams"].append(len(data))
        rec["raw_datagrams"].append(data)
        rec["initials"].append({k: v for k, v in packet.items() if k != "crypto"}
                               | {"dcid_len": len(packet["dcid"]), "scid_len": len(packet["scid"])})
        rec["crypto"] += packet["crypto"]
        hello = _client_hello(rec["crypto"])
        if hello is not None:
            rec["hello_bytes"] = hello
            rec["hello"], rec["transport_parameters"] = hello_record(hello)

    def close(self) -> None:
        self._loop.call_soon_threadsafe(self._transport.close)
        self._loop.call_soon_threadsafe(self._loop.stop)
