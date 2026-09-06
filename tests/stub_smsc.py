"""Minimal in-process SMSC stub used by the test suite.

Speaks just enough SMPP v3.4 to drive SMPPClient over a real localhost socket:
answers bind/submit/enquire_link/unbind, records every received PDU, and can
push arbitrary deliver_sm PDUs (including deliberately malformed ones).
"""
import socket
import struct
import threading
from typing import Dict, List, NamedTuple, Optional, Tuple

import smpp_tranceiver as m


class ReceivedPDU(NamedTuple):
    command_id: int
    command_status: int
    sequence_number: int
    body: bytes


class SubmitSM(NamedTuple):
    sequence_number: int
    source_addr: str
    dest_addr: str
    esm_class: int
    data_coding: int
    sm_length: int
    sm_bytes: bytes
    tlvs: Dict[int, bytes]

    @property
    def sar_ref(self) -> Optional[int]:
        raw = self.tlvs.get(m.TLV_SAR_MSG_REF_NUM)
        return struct.unpack('>H', raw)[0] if raw else None

    @property
    def sar_part(self) -> Optional[int]:
        raw = self.tlvs.get(m.TLV_SAR_SEGMENT_SEQNUM)
        return raw[0] if raw else None

    @property
    def sar_total(self) -> Optional[int]:
        raw = self.tlvs.get(m.TLV_SAR_TOTAL_SEGMENTS)
        return raw[0] if raw else None


def pack_pdu(command_id: int, status: int, seq: int, body: bytes = b'') -> bytes:
    return struct.pack('>IIII', 16 + len(body), command_id, status, seq) + body


def _parse_tlvs(tail: bytes) -> Dict[int, bytes]:
    tlvs = {}
    while len(tail) >= 4:
        tag, length = struct.unpack('>HH', tail[:4])
        tlvs[tag] = tail[4:4 + length]
        tail = tail[4 + length:]
    return tlvs


def parse_submit_sm(seq: int, body: bytes) -> SubmitSM:
    rest = body[1:]                       # service_type (empty C-string)
    rest = rest[2:]                       # source ton/npi
    source_addr, rest = m.decode_cstring(rest)
    rest = rest[2:]                       # dest ton/npi
    dest_addr, rest = m.decode_cstring(rest)
    esm_class = rest[0]
    rest = rest[3:]                       # esm_class, protocol_id, priority_flag
    _schedule, rest = m.decode_cstring(rest)
    _validity, rest = m.decode_cstring(rest)
    data_coding = rest[2]
    sm_length = rest[4]
    sm_bytes = rest[5:5 + sm_length]
    return SubmitSM(seq, source_addr, dest_addr, esm_class, data_coding,
                    sm_length, sm_bytes, _parse_tlvs(rest[5 + sm_length:]))


def build_deliver_sm(seq: int, payload: bytes, esm_class: int = 0x00,
                     data_coding: int = 0, tlvs: bytes = b'',
                     source_addr: bytes = b'12345',
                     dest_addr: bytes = b'67890') -> bytes:
    body = (
        b'\x00' +                                   # service_type
        b'\x01\x01' + source_addr + b'\x00' +
        b'\x01\x01' + dest_addr + b'\x00' +
        bytes([esm_class]) + b'\x00\x00' +          # esm_class, protocol_id, priority
        b'\x00' + b'\x00' +                         # schedule, validity
        b'\x00\x00' + bytes([data_coding]) + b'\x00' +
        bytes([len(payload)]) + payload + tlvs
    )
    return pack_pdu(m.DELIVER_SM, 0, seq, body)


class StubSMSC:
    """Single-connection SMSC stub running on a background thread."""

    def __init__(self, host: str = '127.0.0.1'):
        self._srv = socket.socket()
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv.bind((host, 0))
        self._srv.listen(1)
        self._srv.settimeout(5)
        self.host, self.port = self._srv.getsockname()
        self.received: List[ReceivedPDU] = []
        self.parse_error: Optional[Exception] = None
        self._conn: Optional[socket.socket] = None
        self._connected = threading.Event()
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    # ---- lifecycle ----
    def start(self) -> 'StubSMSC':
        self._thread.start()
        return self

    def stop(self):
        self._stop.set()
        for sock in (self._conn, self._srv):
            try:
                if sock:
                    sock.close()
            except OSError:
                pass
        self._thread.join(timeout=2)

    def __enter__(self) -> 'StubSMSC':
        return self.start()

    def __exit__(self, *exc):
        self.stop()

    # ---- pushing PDUs at the client ----
    def send_raw(self, data: bytes):
        assert self._connected.wait(5), "client never connected"
        self._conn.sendall(data)

    def send_deliver_sm(self, seq: int, payload: bytes, **kwargs):
        self.send_raw(build_deliver_sm(seq, payload, **kwargs))

    def send_enquire_link(self, seq: int):
        self.send_raw(pack_pdu(m.ENQUIRE_LINK, 0, seq))

    # ---- inspection ----
    def pdus(self, command_id: int) -> List[ReceivedPDU]:
        with self._lock:
            return [p for p in self.received if p.command_id == command_id]

    def submits(self) -> List[SubmitSM]:
        return [parse_submit_sm(p.sequence_number, p.body) for p in self.pdus(m.SUBMIT_SM)]

    def wait_for(self, command_id: int, count: int, timeout: float = 5) -> bool:
        deadline = threading.Event()
        end = threading.TIMEOUT_MAX if timeout is None else timeout
        step = 0.02
        waited = 0.0
        while waited < end:
            if len(self.pdus(command_id)) >= count:
                return True
            deadline.wait(step)
            waited += step
        return len(self.pdus(command_id)) >= count

    # ---- server loop ----
    def _serve(self):
        try:
            conn, _ = self._srv.accept()
        except OSError:
            return
        self._conn = conn
        self._connected.set()
        while not self._stop.is_set():
            try:
                pdu = m.read_one_pdu(conn)
            except Exception as e:
                if not self._stop.is_set() and not isinstance(e, (ConnectionError, OSError)):
                    self.parse_error = e
                return
            _len, cmd_id, status, seq = struct.unpack('>IIII', pdu[:16])
            with self._lock:
                self.received.append(ReceivedPDU(cmd_id, status, seq, pdu[16:]))
            self._respond(conn, cmd_id, seq)

    def _respond(self, conn: socket.socket, cmd_id: int, seq: int):
        if cmd_id == m.BIND_TRANSCEIVER:
            conn.sendall(pack_pdu(m.BIND_TRANSCEIVER | 0x80000000, 0, seq, b'stub-smsc\x00'))
        elif cmd_id == m.SUBMIT_SM:
            conn.sendall(pack_pdu(m.SUBMIT_SM_RESP, 0, seq, b'msgid-%d\x00' % seq))
        elif cmd_id == m.ENQUIRE_LINK:
            conn.sendall(pack_pdu(m.ENQUIRE_LINK_RESP, 0, seq))
        elif cmd_id == m.UNBIND:
            conn.sendall(pack_pdu(m.UNBIND_RESP, 0, seq))


def reassemble(parts: List[SubmitSM], data_coding: int) -> str:
    payload = b''.join(p.sm_bytes for p in sorted(parts, key=lambda p: p.sar_part or 0))
    return payload.decode('utf-16-be' if data_coding == 8 else 'ascii')


def bound_client(stub: StubSMSC, enquire_interval: int = 1) -> Tuple[m.SMPPClient, threading.Thread]:
    """Connect, bind and start serve_forever on a background thread."""
    client = m.SMPPClient(stub.host, stub.port, 'user', 'pass',
                          enquire_interval=enquire_interval)
    client.connect()
    client.bind_transceiver()
    assert client.read_until_bound(timeout=5), "bind failed"
    client.start_keepalive()

    def _loop():
        try:
            client.serve_forever()
        except Exception:
            pass  # socket closed at teardown

    thread = threading.Thread(target=_loop, daemon=True)
    thread.start()
    return client, thread
