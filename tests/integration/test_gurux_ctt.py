"""The conformance tests of GXDLMSDirector against the pycosem simulator.

    docker build -t pycosem-gurux-ctt tests/integration/gurux_ctt
    pytest -m integration tests/integration/test_gurux_ctt.py

The HDLC run takes about five minutes, most of it waiting for time-outs.
See ``gurux_ctt/README.md`` for what this does and does not show.
"""

from __future__ import annotations

import html
import os
import re
import subprocess

import pytest

from pycosem.cosem.data import DlmsData
from pycosem.cosem.interface_classes import ClassId
from pycosem.simulator import ClientProfile, Mechanism, example_meter, serve

pytestmark = pytest.mark.integration

IMAGE = "pycosem-gurux-ctt"

#: Findings that are the tester's own, by the start of its message. Each was
#: checked against its source and the traffic; README.md has the details.
TESTER_FAULTS = (
    # Sends BE 10 around 17 octets, which is not valid BER.
    "T_APPL_OPEN_11 failed",
    # Wants a GetResponse to a GetRequest choice that does not exist; Green Book
    # ed. 5, 9.2.4 has such a request discarded or answered EXCEPTION-response.
    "T_APPL_DATA_LN_N1 failed",
    # Compares the DLMS version as text: 6 is not 06.
    "AssociationLogicalName 0.0.40.0.0.255 Get 5 is",
    # Set the conformance to propose, but 62 1E 5D is still what is sent.
    "Empty service test failed",
    "Proposed conformance service test failed",
    # Its unknown command 0x94 is an I-frame, to which a disconnected station
    # answers DM.
    "Test #9 failed",
    # Sets MaxInfoTX to 4; its library throws below 32 and sends nothing.
    "Test #15 failed",
)
#: These AARQs are hard-coded without authentication, and LN_N3 sends plain
#: requests into a ciphered association. A client that has to authenticate is
#: rightly refused.
UNAUTHENTICATED = tuple(
    f"T_APPL_{name} {verdict}"
    for name in ("OPEN_7", "OPEN_12", "OPEN_14", "DATA_LN_N3")
    for verdict in ("failed", "test failed")
)
EK, AK = bytes(range(16)), bytes(range(0xD0, 0xE0))
CIPHERED = (
    "dev.SystemTitle=4142434445464748",
    f"dev.BlockCipherKey={EK.hex()}",
    f"dev.AuthenticationKey={AK.hex()}",
    "dev.FrameCounter=0.0.43.1.0.255",
    "dev.Security=AuthenticationEncryption",
)
#: Client SAP, tester options and further findings to expect, by run.
RUNS = {
    "WRAPPER": (16, (), ()),
    "HDLC": (16, (), ()),
    "LLS": (17, ("dev.Authentication=Low", "dev.Password=12345678"), UNAUTHENTICATED),
    "GMAC": (18, ("dev.Authentication=HighGMAC", *CIPHERED), UNAUTHENTICATED),
    "SHA256": (
        19,
        ("dev.Authentication=HighSHA256", "dev.Password=0123456789ABCDEF", *CIPHERED),
        UNAUTHENTICATED,
    ),
}
#: Lines that belong to the finding before them.
CONTINUATION = ("<", "invalid.", "Expected:", "Actual:", "Meter expects")


def _image_exists() -> bool:
    try:
        return not subprocess.run(
            ["docker", "image", "inspect", IMAGE], capture_output=True, check=False
        ).returncode
    except FileNotFoundError:
        return False


def _errors(report: str) -> list[str]:
    text = re.sub(r"<(?:br|li|h\d|p|tr|div)[^>]*>", "\n", report)
    lines = [html.unescape(re.sub(r"<[^>]+>", "", line)).strip() for line in text.splitlines()]
    found, inside = [], False
    for line in filter(None, lines):
        if line.startswith("Errors"):
            inside, line = True, line.removeprefix("Errors")
        elif line.startswith(("Warnings", "Info")):
            inside = False
        if inside and line:
            if found and line.startswith(CONTINUATION):
                found[-1] += "\n" + line
            else:
                found.append(line)
    return found


@pytest.mark.parametrize("name", RUNS)
def test_conformance(name, tmp_path):
    if not _image_exists():
        pytest.skip(f"no {IMAGE} image")
    client, options, refused = RUNS[name]
    sim = example_meter(encryption_key=EK, authentication_key=AK)
    sim.clients[17] = ClientProfile(Mechanism.LLS, b"12345678")
    sim.clients[18] = ClientProfile(Mechanism.HLS_GMAC, ciphered=True)
    sim.clients[19] = ClientProfile(Mechanism.HLS_SHA256, b"0123456789ABCDEF", ciphered=True)
    # HDLC test #2 idles for the default 120 s plus its own 2 s time-out and
    # wants the link up; #3 idles for 1.1 times this value and wants it down.
    setup = next(key for key in sim.objects if key[0] == ClassId.IEC_HDLC_SETUP)
    sim.objects[setup][8] = DlmsData.uint16(130)
    hdlc = name == "HDLC"
    server = serve(sim, "127.0.0.1", 0, hdlc=hdlc, hdlc_physical=1 if hdlc else None)
    try:
        run = subprocess.run(
            [
                *("docker", "run", "--rm", "--network", "host"),
                *("--user", f"{os.getuid()}:{os.getgid()}", "-e", "HOME=/tmp"),
                *("-v", f"{tmp_path}:/results", IMAGE),
                *("127.0.0.1", str(server.server_address[1]), "/results"),
                f"dev.InterfaceType={'HDLC' if hdlc else 'WRAPPER'}",
                f"dev.ClientAddress={client}",
                *("dev.LogicalAddress=1", "dev.PhysicalAddress=1", *options),
            ],
            capture_output=True,
            text=True,
            timeout=1800,
            check=False,
        )
    finally:
        server.shutdown()
        server.server_close()
    report = tmp_path / "Results.html"
    assert report.exists(), run.stdout[-2000:] + run.stderr[-2000:]
    # Guard against a run that ended early and so found nothing.
    assert "REL_P1 passed" in report.read_text(errors="replace")
    errors = _errors(report.read_text(errors="replace"))
    unexpected = [e for e in errors if not e.startswith(TESTER_FAULTS + refused)]
    assert not unexpected, "\n".join(unexpected)
