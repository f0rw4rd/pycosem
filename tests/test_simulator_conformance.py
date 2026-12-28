"""Server-side rules of the Green Book that the simulator must keep.

Raw APDUs and frames, because pycosem's own client never sends these. Found
with the Gurux conformance tests (``tests/integration/test_gurux_ctt.py``).
"""

from __future__ import annotations

import pytest

from pycosem.cosem.data import DlmsData
from pycosem.hdlc.address import HdlcAddress
from pycosem.hdlc.framing import (
    FrameReader,
    FrameType,
    HdlcFrame,
    control_i,
    control_rr,
    encode_frame,
)
from pycosem.security.ciphering import wrap
from pycosem.security.context import SecurityContext
from pycosem.security.general import KeyInfo, wrap_general_ciphering
from pycosem.simulator import HdlcServer, _Session, example_meter

PF = 0x10
CONTEXT_LN = "A109060760857405080101"
CLOCK_TIME = "C001C1 0008 0000010000FF 02 00"


def aarq(conformance="621E5D", pdu="FFFF", context=CONTEXT_LN, version="06", prefix=""):
    initiate = f"01000000{version}5F1F0400{conformance}{pdu}"
    size = len(initiate) // 2
    body = bytes.fromhex(prefix + context + f"BE{size + 2:02X}04{size:02X}" + initiate)
    return bytes([0x60, len(body)]) + body


def associated(**kw):
    sim, session = example_meter(), _Session(client_sap=16)
    assert sim.handle(aarq(**kw), session)[0] == 0x61
    return lambda apdu: sim.handle(bytes.fromhex(apdu), session)


def initiate_error(reply: bytes) -> int:
    assert reply[-4:-1] == bytes.fromhex("0E0106")
    return reply[-1]


@pytest.mark.parametrize(
    ("options", "error"),
    [
        ({"version": "05"}, 1),
        ({"conformance": "000000"}, 2),
        ({"pdu": "000B"}, 3),
    ],
)
def test_initiate_errors(options, error):
    assert initiate_error(example_meter().handle(aarq(**options), _Session(client_sap=16))) == error


def test_unknown_context_is_rejected_with_an_aare():
    reply = example_meter().handle(aarq(context="A109060760857405080109"), _Session(client_sap=16))
    assert reply[0] == 0x61
    assert bytes.fromhex("A203020101A305A103020102") in reply


@pytest.mark.parametrize(("version", "accepted"), [("80020284", True), ("80020244", False)])
def test_acse_protocol_version(version, accepted):
    reply = example_meter().handle(aarq(prefix=version), _Session(client_sap=16))
    assert (bytes.fromhex("A203020100") in reply) is accepted
    if not accepted:  # acse-service-provider: no-common-acse-version
        assert bytes.fromhex("A305A203020102") in reply


def test_only_negotiated_services_are_served():
    ask = associated(conformance="000010")  # GET alone
    assert ask(CLOCK_TIME)[:4] == bytes.fromhex("C401C100")
    refused = bytes.fromhex("D80102")
    assert ask("C101C1 0008 0000010000FF 03 00 100000") == refused  # SET
    assert ask("C001C1 0008 0000010000FF 00 00") == refused  # attribute 0
    assert ask("C003C1 01 0008 0000010000FF 02 00") == refused  # with-list
    assert ask("050102FA00") == refused  # a short-name service


def test_smallest_client_pdu_gets_blocks_that_fit():
    ask = associated(pdu="0040")
    reply, blocks = ask("C001C1 000F 0000280000FF 02 00"), 0
    while True:
        assert reply[:2] == bytes.fromhex("C402") and len(reply) <= 0x40
        blocks += 1
        if reply[3]:
            break
        reply = ask(f"C002C1{blocks:08X}")
    assert blocks > 1


def test_association_object_is_readable_without_its_secret():
    ask = associated()
    for attribute in (1, 3, 4, 5, 6, 8, 9):
        assert ask(f"C001C1 000F 0000280000FF {attribute:02X} 00")[3] == 0, attribute
    assert ask("C001C1 000F 0000280000FF 07 00")[3] == 1


@pytest.mark.parametrize(
    ("write", "result"),
    [
        ("0008 0000010000FF 03 00 100000", 0),  # time_zone
        ("0008 0000010000FF 03 00 090100", 12),  # type-unmatched
        ("0008 0000010000FF 01 00 09060000010000FF", 3),  # read-write-denied
        ("0008 0000630000FF 03 00 100000", 4),  # object-undefined
        ("0003 0000010000FF 03 00 100000", 9),  # object-class-inconsistent
    ],
)
def test_set_results(write, result):
    assert associated()("C101C1" + write)[3] == result


def test_short_name_association_has_a_logical_name():
    ask = associated(context="A109060760857405080102", conformance="1C0320")
    assert ask("050102FA00") == bytes.fromhex("0C010009060000280000FF")


def test_set_blocks_must_be_in_order():
    ask = associated()
    first = "C102C1 0008 0000010000FF 03 00 00 00000001 01 10"
    assert ask("C103C1 01 00000002 01 00")[-5] == 18  # no-long-set-in-progress
    assert ask(first) == bytes.fromhex("C502C100000001")
    assert ask("C103C1 01 00000003 01 00")[-5] == 19  # data-block-number-invalid
    assert ask("C103C1 01 00000002 01 00")[-5] == 18  # and that ended it
    ask(first)
    assert ask("C103C1 01 00000002 03 000000")[-5] == 12  # trailing octet
    ask(first)
    assert ask("C103C1 01 00000002 02 0000")[-5] == 0


def test_unconfirmed_set_is_done_but_not_answered():
    ask = associated()
    assert ask("C10181 0008 0000010000FF 03 00 10001E") is None
    assert ask("C001C1 0008 0000010000FF 03 00") == bytes.fromhex("C401C10010001E")


class Line:
    """The client end of a link to an :class:`HdlcServer`."""

    def __init__(self, **options):
        self.now, self.sent = 0.0, bytearray()
        self.server = HdlcServer(example_meter(), self, clock=lambda: self.now, **options)
        self.reader = FrameReader()

    def sendall(self, data):
        self.sent += data

    def ask(self, control, info=b"", client=16):
        self.sent.clear()
        frame = HdlcFrame(HdlcAddress(1), HdlcAddress(client), control, info)
        self.server.feed(encode_frame(frame))
        return self.reader.feed(bytes(self.sent))

    def kinds(self, *args, **kw):
        return [f.kind for f in self.ask(*args, **kw)]


SNRM, DISC = FrameType.SNRM | PF, FrameType.DISC | PF


def test_disconnected_station_answers_dm():
    line = Line()
    for control in (DISC, control_rr(0), control_i(0, 0)):
        assert line.kinds(control) == [FrameType.DM]
    assert line.kinds(SNRM) == [FrameType.UA]
    assert line.kinds(DISC) == [FrameType.UA]
    assert line.kinds(DISC) == [FrameType.DM]


def test_station_is_silent_unless_polled():
    line = Line()
    assert line.kinds(FrameType.SNRM & ~PF) == []
    assert line.kinds(SNRM) == [FrameType.UA]
    assert line.kinds(control_rr(0, False)) == []


@pytest.mark.parametrize(
    ("control", "info", "reason"),
    [
        (control_rr(3), b"", 0x08),  # Z: invalid N(R)
        (control_rr(0), b"\x00", 0x03),  # W+X: information not permitted
        (control_i(0, 0), bytes(200), 0x04),  # Y: longer than announced
    ],
)
def test_frame_reject_lasts_until_the_link_is_set_up_again(control, info, reason):
    line = Line()
    line.ask(SNRM)
    (frame,) = line.ask(control, info)
    assert frame.kind == FrameType.FRMR
    assert frame.info[2] == reason
    assert line.kinds(control_rr(0)) == [FrameType.FRMR]
    assert line.kinds(SNRM) == [FrameType.UA]
    assert line.kinds(control_rr(0)) == [FrameType.RR]


def test_unacknowledged_response_is_sent_again():
    line = Line()
    line.ask(SNRM)
    request = bytes.fromhex("E6E600") + aarq()
    (first,) = line.ask(control_i(0, 0), request)
    (again,) = line.ask(control_rr(0))
    assert first.kind == again.kind == FrameType.I
    assert (again.ns, again.info) == (first.ns, first.info)
    assert line.kinds(control_rr(1)) == [FrameType.RR]


def test_inactivity_timeout_disconnects():
    line = Line(inactivity_timeout=120)
    line.ask(SNRM)
    line.now = 119
    assert line.kinds(control_rr(0)) == [FrameType.RR]
    line.now += 121
    assert line.kinds(control_rr(0)) == [FrameType.DM]


def test_another_client_does_not_disturb_the_link():
    line = Line()
    line.ask(SNRM)
    assert line.kinds(DISC, client=17) == [FrameType.DM]
    assert line.kinds(control_rr(0)) == [FrameType.RR]


def test_closing_flag_does_not_open_a_frame_after_our_answer():
    line = Line()
    snrm = encode_frame(HdlcFrame(HdlcAddress(1), HdlcAddress(16), SNRM))
    line.server.feed(snrm)
    line.sent.clear()
    line.server.feed(snrm[1:])
    assert not line.sent
    # Without a poll in between the flag is shared as usual.
    line.server.feed(encode_frame(HdlcFrame(HdlcAddress(1), HdlcAddress(16), FrameType.UI)))
    line.server.feed(snrm[1:])
    assert line.sent


def test_exception_response_to_a_ciphered_request_is_plain():
    # There is no glo-exception-response; wrapping one raised, and the client
    # got other-reason in place of service-not-supported.
    key = bytes(16)
    sim = example_meter(encryption_key=key, authentication_key=key)
    session = _Session(client_sap=16, associated=True, ciphered=True)
    client = SecurityContext(key, key, client_system_title=b"CLIENT01")
    sim.security.server_system_title = b"CLIENT01"  # as an AARQ would
    write = wrap(client, bytes.fromhex("060102FA100110001E"))
    assert sim.handle(write, session) == bytes.fromhex("D80102")


def test_each_key_has_its_own_invocation_counter():
    key = bytes(16)
    sim = example_meter(encryption_key=key, authentication_key=key)
    sim.security.server_system_title = b"CLIENT01"
    session = _Session(client_sap=16, associated=True, ciphered=True)
    client = SecurityContext(key, key, client_system_title=b"CLIENT01")
    dedicated = bytes(range(16))
    sim.security.set_dedicated_key(dedicated)
    get = bytes.fromhex("C001C1 0008 0000010000FF 03 00")

    def ask(ic, **kw):
        client._next_ic = ic
        apdu = wrap(client, get, **kw)
        reply = sim.handle(apdu, session)
        return reply.hex() if reply[0] == 0xD8 else hex(reply[0])

    assert ask(100) == "0xcc"
    assert ask(100) == "d8010600000064"
    client.set_dedicated_key(dedicated)
    session.dedicated = True
    assert ask(1, dedicated=True) == "0xd4"  # below 100, but of another key
    assert ask(1, dedicated=True) == "d8010600000001"
    assert not ask(101).startswith("d8")  # the global key goes on from 100


def test_wrapped_key_starts_its_own_counter():
    key = bytes(16)
    sim = example_meter(encryption_key=key, authentication_key=key)
    sim.security.server_system_title = b"CLIENT01"
    sim.security.master_key = key
    session = _Session(client_sap=16, associated=True, ciphered=True)
    client = SecurityContext(key, key, client_system_title=b"CLIENT01", master_key=key)
    get = bytes.fromhex("C001C1 0008 0000010000FF 03 00")
    client._next_ic = 100
    assert sim.handle(wrap(client, get), session)[0] == 0xCC
    client._next_ic = 1
    title = sim.security.client_system_title
    request = wrap_general_ciphering(client, get, title, KeyInfo("wrapped"))
    assert sim.handle(request, session)[0] != 0xD8
    assert sim.handle(request, session) == bytes.fromhex("D8010600000001")


def test_nothing_is_served_before_hls_authentication_completes():
    sim, session = example_meter(), _Session(client_sap=16, associated=True)
    session.hls_pending = True
    relay = next(v for (cid, _), v in sim.objects.items() if cid == 70)
    disconnect = "C301C1 0046 000060030AFF 01 01 0F00"
    assert sim.handle(bytes.fromhex(disconnect), session) == bytes.fromhex("C701C10300")
    assert relay[2].value is True
    session.logical_names = False
    clock = next(b for (cid, _), b in sim.base_names.items() if cid == 8)
    read = bytes.fromhex("050102") + (clock + 0x10).to_bytes(2, "big")
    assert sim.handle(read, session) == bytes.fromhex("0C010103")


@pytest.mark.parametrize("pdu", [48, 64, 100, 127, 128, 160, 256, 300, 1024])
def test_ciphered_responses_fit_the_client_pdu(pdu):
    key = bytes(16)
    sim = example_meter(encryption_key=key, authentication_key=key)
    sim.security.server_system_title = b"CLIENT01"
    client = SecurityContext(key, key, client_system_title=b"CLIENT01")
    for size in (*range(1, 60), *range(max(pdu - 50, 1), pdu + 10), 2 * pdu):
        sim.add_object(1, "0.0.96.9.9.255", {2: DlmsData.octet_string(bytes(size))})
        session = _Session(client_sap=16, associated=True, ciphered=True, client_max_pdu=pdu)
        request = wrap(client, bytes.fromhex("C001C1 0001 0000600909FF 02 00"))
        assert len(sim.handle(request, session)) <= pdu, size


@pytest.mark.parametrize("request_", ["", "C0", "C001", "C001C1", "C001C10008000001", "C102", "C3"])
def test_truncated_request(request_, caplog):
    session = _Session(client_sap=16, associated=True)
    assert example_meter().handle(bytes.fromhex(request_), session) == bytes.fromhex("D80102")
    assert not any(r.exc_info for r in caplog.records)
