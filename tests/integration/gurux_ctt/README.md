# Gurux conformance tests against the simulator

Builds [GXDLMSDirector](https://github.com/Gurux/GXDLMSDirector) (GPL-2.0-only,
pinned by commit) under Mono and runs its conformance tests without the UI.
Their names follow the DLMS UA conformance test plan (`T_HDLC_*`, `T_APPL_*`).
The tester is a client that examines a meter, so it checks `pycosem.simulator`
and the codecs under it, not `pycosem.Client`.

    docker build -t pycosem-gurux-ctt tests/integration/gurux_ctt
    pytest -m integration tests/integration/test_gurux_ctt.py

This is not a DLMS UA certification. The runs use logical names: without
security over the wrapper and HDLC, and over the wrapper with LLS and with
HLS-GMAC and HLS-SHA256 under authenticated encryption (suite 0). By hand, against any meter:

    docker run --rm --network host -v "$PWD/out:/results" pycosem-gurux-ctt \
        HOST PORT /results dev.InterfaceType=HDLC dev.ClientAddress=16 \
        dev.LogicalAddress=1 dev.PhysicalAddress=1

`dev.*` sets a `GXDLMSDevice` property, `set.*` a `GXConformanceSettings` one.
`Results.html` is the report and `Trace.txt` the traffic.

## Changes to the tester

| Build argument | Without it |
|---|---|
| `PATCH_ECHO=1` | Gurux.DLMS drops an RR whose control byte equals its own last one as an echo, though the addresses differ. HDLC test #1 waits for just that RR. |
| `PATCH_HEX=1` | The basic tests' templates have decimal class ids and are read as hex: 17 asks for class 23. |

Set either to 0 for the tester as published.

## Findings that remain

Each was checked against the tester's source and the traffic. The test ignores
these and fails on any other.

| Finding | Cause |
|---|---|
| `T_APPL_OPEN_11` | Its AARQ says `BE 10` around 17 octets. With the length corrected the simulator accepts it. |
| `T_APPL_DATA_LN_N1` | Subtest 1 sends GetRequest choice 4, which does not exist, and accepts only a GetResponse with read-write-denied. Green Book ed. 5 (public excerpt), 9.2.4: an erroneous confirmed request is normally discarded, but the server may answer with an EXCEPTION-response. That is what we send. Later editions were not checked. |
| Association LN `Get 5` | Compares the DLMS version as text, `6` with `06`. Follows from `PATCH_HEX`. |
| Empty service, proposed conformance | Set the conformance to 0 and to GET, but every AARQ still proposes `62 1E 5D`. |
| HDLC #9 | Its "unknown command" `0x94` is an I-frame; a disconnected station answers DM. |
| HDLC #15 | Sets `MaxInfoTX` to 4. The library throws below 32, so no AARQ is sent. |

With LLS and HLS also `T_APPL_OPEN_7`, `OPEN_12`, `OPEN_14` and `DATA_LN_N3`:
their AARQs are hard-coded without authentication, or they send plain requests
into a ciphered association, so the refusal they report is the right answer.

Short names (`dev.UseLogicalNameReferencing=false`) are not automated. The
tester's library reports "Invalid tag" for `0C 01 00 09 06 00 00 60 01 00 FF`,
a plain read of one logical name, and most of its tests use logical names
regardless.
