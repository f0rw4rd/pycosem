# Gurux conformance tests against the simulator

Builds [GXDLMSDirector](https://github.com/Gurux/GXDLMSDirector) (GPL-2.0-only,
pinned by commit) under Mono and runs its conformance tests without the UI.
Their names follow the DLMS UA conformance test plan (`T_HDLC_*`, `T_APPL_*`).
The tester is a client that examines a meter, so it checks `pydlms.simulator`
and the codecs under it, not `pydlms.Client`.

    docker build -t pydlms-gurux-ctt tests/integration/gurux_ctt
    pytest -m integration tests/integration/test_gurux_ctt.py

This is not a DLMS UA certification, and it covers only logical-name
referencing without security. By hand, against any meter:

    docker run --rm --network host -v "$PWD/out:/results" pydlms-gurux-ctt \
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
| `T_APPL_DATA_LN_N1` | Subtest 1 sends GetRequest choice 4, which does not exist, and accepts only a GetResponse with read-write-denied. We send an exception-response. This is a difference of reading: the standard text was not at hand. |
| Association LN `Get 5` | Compares the DLMS version as text, `6` with `06`. Follows from `PATCH_HEX`. |
| Empty service, proposed conformance | Set the conformance to 0 and to GET, but every AARQ still proposes `62 1E 5D`. |
| HDLC #9 | Its "unknown command" `0x94` is an I-frame; a disconnected station answers DM. |
| HDLC #15 | Sets `MaxInfoTX` to 4. The library throws below 32, so no AARQ is sent. |
