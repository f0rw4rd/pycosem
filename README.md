# pycosem

[![CI](https://github.com/f0rw4rd/pycosem/actions/workflows/ci.yml/badge.svg)](https://github.com/f0rw4rd/pycosem/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/pycosem)](https://pypi.org/project/pycosem/)
[![Python](https://img.shields.io/pypi/pyversions/pycosem)](https://pypi.org/project/pycosem/)
[![License](https://img.shields.io/github/license/f0rw4rd/pycosem)](https://github.com/f0rw4rd/pycosem/blob/main/LICENSE)
[![Code style: ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)
[![CLA](https://img.shields.io/badge/CLA-required-blue)](https://github.com/f0rw4rd/pycosem/blob/main/CONTRIBUTING.md)

A Python library for reading smart meters over DLMS/COSEM (IEC 62056), the
protocol most electricity meters in Europe and many other regions speak.

pycosem talks to a meter over TCP, a serial line, an optical probe or a wired
M-Bus, sets up a plain or secured association, and reads and writes COSEM
objects. It also decodes the pushes that meters send on customer interfaces
such as the Austrian, Dutch and Norwegian P1/HAN ports. Packets are defined
with the [construct](https://construct.readthedocs.io/) library.

> Status: **alpha**. The API may change before 1.0.

## Features

- **Transports**: TCP and UDP (wrapper), HDLC over TCP or serial, IEC 62056-21
  optical probes including battery-meter wake-up, and wired M-Bus
- **Associations**: Logical-Name and Short-Name referencing, every
  authentication level from none and LLS up to HLS-GMAC and ECDSA
- **Services**: GET, SET, ACTION with block transfer, with-list requests,
  selective access, general-block-transfer and ACCESS
- **Security**: suites 0, 1 and 2 (AES-GCM, ECDH, ECDSA), dedicated and
  broadcast keys, key transfer and agreement, certificates, invocation-counter
  checks, and keys kept in an HSM if you want
- **Push decoding**: DataNotification, EventNotification and DSMR P1
  telegrams, with profiles for Norwegian HAN, Austrian P1 and Wiener Netze
- **COSEM model**: typed objects for 48 interface classes, load profiles with
  timestamps and scalers, access rights, an OBIS name catalogue
- **Tooling**: a CLI, a frame explainer, session recording and redaction,
  and a built-in meter simulator to try everything without hardware

## Requirements

- Python 3.10+
- `construct>=2.10`

### Optional

| Extra | Package | Needed for |
|-------|---------|------------|
| `crypto` | `cryptography>=41.0` | Encrypted associations and pushes, HLS mechanisms 2 (AES), 5 (GMAC) and 7 (ECDSA) |
| `serial` | `pyserial>=3.5` | Serial lines, optical probes and wired M-Bus |
| `all` | both | Everything above |

## Installation

```bash
pip install pycosem            # core
pip install "pycosem[all]"     # with encryption and serial ports
```

From source:

```bash
git clone https://github.com/f0rw4rd/pycosem.git
cd pycosem
pip install -e ".[dev]"
```

Version 0.1.0 was called `pydlms-client`, with `import pydlms`. To upgrade,
uninstall it, install `pycosem` and change the imports.

## Usage

Read a few values from a meter's public client:

```python
from pycosem import DlmsClient

with DlmsClient.tcp("192.0.2.10", 4059) as meter:
    print(meter.get_register("1.0.1.8.0.255"))    # 12345678 Wh
    print(meter.get_clock())
    for entry in meter.get_association_view():
        print(entry)
```

A secured association (HLS-GMAC, suite 0) over HDLC on a serial port:

```python
from pycosem import DlmsClient, Mechanism, SecurityContext

security = SecurityContext(
    encryption_key=bytes.fromhex("000102030405060708090A0B0C0D0E0F"),
    authentication_key=bytes.fromhex("D0D1D2D3D4D5D6D7D8D9DADBDCDDDEDF"),
    client_system_title=b"PYCOSEM1",
    invocation_counter=1234,     # continue from the meter's last counter
)
with DlmsClient.serial("/dev/ttyUSB0", 9600, client_sap=1,
                       mechanism=Mechanism.HLS_GMAC, security=security) as meter:
    profile = meter.read_profile("1.0.99.1.0.255", typed=True, scalers=True)
    for stamp, energy in profile.rows:
        print(stamp.to_datetime(), energy)
```

Decode the encrypted pushes from a customer interface:

```python
from pycosem import PushDecoder, SecurityContext
from pycosem.profiles import get_profile
from pycosem.security.suites import SecurityPolicy

security = SecurityContext(bytes.fromhex("36C6..."), policy=SecurityPolicy.ENCRYPTED)
decoder = PushDecoder("mbus", security, profile=get_profile("netz-noe-p1"))
for message in decoder.feed(serial_bytes):
    print(message.get("1.0.1.8.0.255"), message.get("1.0.32.7.0.255"))
```

`DlmsClient.optical()` and `DlmsClient.mbus()` work the same way for optical
probes and wired M-Bus.

More:

- [`examples/`](https://github.com/f0rw4rd/pycosem/tree/main/examples) has
  runnable scripts for each topic. They use the built-in simulator unless
  you point them at a meter.
- [GUIDE.md](https://github.com/f0rw4rd/pycosem/blob/main/GUIDE.md) covers
  connection options, security (suites 1/2, key management, HSMs, broadcast),
  pushes, companion standards, the CLI and debugging in detail.

### CLI

```bash
pycosem read tcp://192.0.2.10:4059 --obis 1.0.1.8.0.255 --register
pycosem profile serial:///dev/ttyUSB0?baud=9600 --obis 1.0.99.1.0.255 --last 4
pycosem push /dev/ttyUSB0 --framing mbus --key 36C666... --profile netz-noe-p1
pycosem decode 7EA08BCEFF0313EEE1E6E700E04000... --key ... --auth-key ...
pycosem simulate --port 4059        # a local meter to try things against
```

### Debugging a meter

`-v` logs every frame and APDU, `-vv` adds hexdumps. `--record session.hex`
saves a session; `pycosem decode --file session.hex` explains it layer by
layer, `pycosem simulate --replay session.hex` serves it again as a test
meter, and `pycosem redact` removes serial numbers, system titles and secrets
before you share it. Keys never appear in logs or `repr`.

## Verification status

pycosem is an unofficial implementation. It is checked against public sources
and other implementations, not certified: DLMS UA certifies meters, and no
certification exists for client libraries.

- **Target editions**: Green Book Ed. 12 (IEC 62056-5-3:2023) and Blue Book
  Ed. 17, written from the public DLMS UA excerpts, national adoptions,
  companion standards and published test vectors. Details no public source
  confirms are marked *unverified* in the code.
- **Cross-checked** against Gurux (.NET and C), OpenMUC jDLMS, cB-Sigma dlms,
  dlms-cosem, the Rust DLMS crates and opendlms, with Wireshark decoding the
  frames pycosem builds, and 16 real meter push captures.
- **Conformance tests**: the simulator runs against those of Gurux's
  GXDLMSDirector over the wrapper and HDLC, with LLS and with ciphered HLS.
  What still fails there and why is in
  [`tests/integration/gurux_ctt`](https://github.com/f0rw4rd/pycosem/blob/main/tests/integration/gurux_ctt/README.md).
  They examine meters, so they say nothing about the client.
- **Not yet**: tested in a live session with a real meter. Push setup v3,
  Disconnect control v2 and the Attestation class from recent Blue Book
  editions are not modelled yet.

Reports from real meters help most: please use the
[meter compatibility](https://github.com/f0rw4rd/pycosem/issues/new?template=device_compat.yml)
issue template. Only connect to meters you own or are authorised to read.

## Development

```bash
pytest                    # unit, crypto known-answer tests, real captures, end to end
pytest -m integration     # serial PTY, Gurux simulator, interop peers (Docker)
```

See [CONTRIBUTING.md](https://github.com/f0rw4rd/pycosem/blob/main/CONTRIBUTING.md)
before opening a pull request.

## Support

If you find this project useful, consider supporting development:

[![Ko-fi](https://ko-fi.com/img/githubbutton_sm.svg)](https://ko-fi.com/f0rw4rd)

## License

Dual-licensed under
[GPL-3.0](https://github.com/f0rw4rd/pycosem/blob/main/LICENSE) and a
[commercial license](https://github.com/f0rw4rd/pycosem/blob/main/LICENSE-COMMERCIAL.md).

Free for open source use under GPL-3.0. If you want to use pycosem in
proprietary products without GPL obligations, a commercial license is
available. Third-party test vectors and reference material are listed in
[THIRD_PARTY.md](https://github.com/f0rw4rd/pycosem/blob/main/THIRD_PARTY.md).

## References

- [DLMS User Association](https://www.dlms.com/), publisher of the Green Book
  (protocol) and the Blue Book (object model)
- [Wireshark DLMS/COSEM display filters](https://www.wireshark.org/docs/dfref/d/dlms.html)
- [construct library](https://construct.readthedocs.io/)

## Trademarks

All marks belong to their owners; used nominatively to describe
interoperability; no endorsement implied.
