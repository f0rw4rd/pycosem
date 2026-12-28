"""Recovery of the client's links from loss and late answers.

Each case failed before: found by running the client against the simulator
over a line that drops, damages and delays frames.
"""

from __future__ import annotations

import time

import pytest

from pycosem.client import DlmsClient
from pycosem.cosem.data import DlmsData
from pycosem.exceptions import DlmsTimeoutError
from pycosem.hdlc.address import HdlcAddress
from pycosem.hdlc.connection import HdlcLink, HdlcParameters
from pycosem.hdlc.framing import (
    LLC_RESPONSE,
    FrameReader,
    FrameType,
    HdlcFrame,
    control_i,
    encode_frame,
)
from pycosem.simulator import HdlcServer, _Session, example_meter
from pycosem.transports.base import LoopbackTransport
from pycosem.wrapper import WrapperLink, encode_wrapper

PF = 0x10
TIMEOUT = 0.03
_ADDRESSES = HdlcAddress(16), HdlcAddress(1)


@pytest.mark.parametrize("cut", [1, 4, 8, 12])
def test_wrapper_response_split_by_a_timeout(cut):
    transport = LoopbackTransport(timeout=TIMEOUT)
    link = WrapperLink(transport, 16, 1, timeout=TIMEOUT)
    link.connect()
    first, second = bytes.fromhex("C401C1001105"), bytes.fromhex("C401C2001107")
    wpdu = encode_wrapper(1, 16, first)
    transport.inject(wpdu[:cut])
    with pytest.raises(DlmsTimeoutError):
        link.receive_apdu()
    transport.inject(wpdu[cut:] + encode_wrapper(1, 16, second))
    assert link.receive_apdu() == first
    assert link.receive_apdu() == second


def test_wrapper_reconnect_forgets_a_partial_response():
    transport = LoopbackTransport(timeout=TIMEOUT)
    link = WrapperLink(transport, 16, 1, timeout=TIMEOUT)
    link.connect()
    transport.inject(encode_wrapper(1, 16, b"\xc4\x01")[:5])
    with pytest.raises(DlmsTimeoutError):
        link.receive_apdu()
    link.connect()
    transport.inject(encode_wrapper(1, 16, b"\xc4\x02"))
    assert link.receive_apdu() == b"\xc4\x02"


class WindowMeter:
    """Sends a segmented response in windows, going back to N(R) when polled,
    and loses each segment in ``lose`` once."""

    def __init__(self, count: int, window: int, lose: list[int]) -> None:
        self.reader = FrameReader()
        self.segments = [bytes([i]) * 20 for i in range(count)]
        self.window, self.lose, self.base = window, set(lose), 0

    def __call__(self, data: bytes) -> bytes:
        out = b""
        for f in self.reader.feed(data):
            if f.kind == FrameType.SNRM:
                info = HdlcParameters(128, 128, self.window, self.window).to_bytes()
                out += encode_frame(HdlcFrame(f.src, f.dest, FrameType.UA | PF, info))
                continue
            if f.kind == FrameType.RR:
                while self.base < len(self.segments) and self.base % 8 != f.nr:
                    self.base += 1
            end = min(self.base + self.window, len(self.segments))
            for i in range(self.base, end):
                if i in self.lose:
                    self.lose.discard(i)
                    continue
                info = (LLC_RESPONSE if i == 0 else b"") + self.segments[i]
                control = control_i(i % 8, 1, i == end - 1)
                more = i < len(self.segments) - 1
                out += encode_frame(HdlcFrame(f.src, f.dest, control, info, more))
        return out


@pytest.mark.parametrize(
    ("window", "count", "lose"),
    [(3, 6, [0]), (7, 14, [0]), (7, 14, [3]), (7, 14, [6]), (7, 14, [13]), (1, 12, [2, 5, 8])],
)
def test_lost_response_segments(window, count, lose):
    # The rest of a window after a gap used up the retries, one per frame, and
    # so did losses spread over a long response.
    meter = WindowMeter(count, window, lose)
    params = HdlcParameters(128, 128, window, window)
    link = HdlcLink(LoopbackTransport(meter, timeout=TIMEOUT), 16, 1, params, timeout=TIMEOUT)
    link.connect()
    link.send_apdu(b"\xc0")
    assert link.receive_apdu() == b"".join(meter.segments)


class Line:
    """The simulator behind a line whose next answers a test can spoil."""

    def __init__(self) -> None:
        self.sim = example_meter()
        self.sim.add_object(1, "0.0.96.9.9.255", {2: DlmsData.octet_string(bytes(400))})
        self.sent, self.held = b"", b""
        self.bursts = 0
        self.hold = 0  # answers that arrive only after the client's time-out
        self.damage = 0  # answers with a length octet that is too large
        self.server = HdlcServer(self.sim, self)
        self.client = DlmsClient(HdlcLink(_Silence(self, timeout=TIMEOUT), 16, 1, timeout=TIMEOUT))
        self.client.connect()

    def sendall(self, data: bytes) -> None:
        self.sent += data

    def __call__(self, data: bytes) -> bytes:
        self.bursts += 1
        self.sent = b""
        self.server.feed(data)
        out, self.held = self.held + self.sent, b""
        if self.hold:
            self.hold -= 1
            self.held, out = out, b""
        if self.damage:
            self.damage -= 1
            out = out[:2] + bytes([out[2] | 0x80]) + out[3:]
        return out


class _Silence(LoopbackTransport):
    """Times out after the time asked for, like a real line."""

    def recv(self, size, timeout=None):
        try:
            return super().recv(size, timeout)
        except DlmsTimeoutError:
            time.sleep(self.timeout if timeout is None else max(timeout, 0))
            raise


def test_late_answer_does_not_break_or_double_later_requests():
    line = Line()
    line.hold = 1
    line.client.get("0.0.96.1.0.255")
    line.client.set("0.0.96.9.9.255", 1, 2, DlmsData.octet_string(b"\x01" * 400))
    line.client.get("0.0.96.1.0.255")
    before = line.bursts
    line.client.get("0.0.96.1.0.255")
    assert line.bursts == before + 1


def test_damaged_length_does_not_swallow_the_answers_to_polls():
    line = Line()
    line.damage = 1
    assert line.client.get("0.0.96.1.0.255").value


def test_slow_frame_survives_a_poll():
    now = [0.0]
    reader = FrameReader(clock=lambda: now[0])
    frame = encode_frame(HdlcFrame(*_ADDRESSES, FrameType.RR | PF))
    reader.feed(frame[:4])
    now[0] = 0.1
    reader.drop_partial(0.5)
    assert len(reader.feed(frame[4:])) == 1
    reader.feed(frame[:4])
    now[0] = 1.0
    reader.drop_partial(0.5)
    assert reader.feed(frame[4:]) == []


def test_late_answer_of_another_service_is_not_taken_for_the_response():
    sim, session = example_meter(), _Session(client_sap=16)
    late: list[bytes] = []
    answered = [True]

    def meter(data: bytes) -> bytes:
        reply = encode_wrapper(1, 16, sim.handle(data[8:], session))
        if not answered[0]:
            late.append(reply)
            return b""
        out = b"".join(late) + reply
        late.clear()
        return out

    link = WrapperLink(LoopbackTransport(meter, timeout=TIMEOUT), 16, 1, timeout=TIMEOUT)
    client = DlmsClient(link)
    client.connect()
    answered[0] = False
    with pytest.raises(DlmsTimeoutError):
        client.set("0.0.1.0.0.255", 8, 3, DlmsData.int16(60))
    answered[0] = True
    assert client.get("0.0.96.1.0.255").value
