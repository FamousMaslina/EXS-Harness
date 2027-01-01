# Full V3.9.1 hardware coverage

[Konica Minolta DiMAGE Z2](Z2.md) adds an ARM little-endian profile with checked application inputs and bounded routines.

The [additional controls](FIXTURES.md) use synthetic device responses.
The C-720UZ queue schedule and paired planes, SU-525 flash command
sink and ISO register mirror, and Nikon RAM relocation and command
recorder have separate evidence boundaries. No new physical timing,
DMA, flash geometry or motor limits are established.

## Fujifilm FinePix F810

The SU-525 profile uses the ZM00558-101 service manual. The block diagram
on p. 23 and PROCESS and PARTNER sheets on pp. 28 and 30 identify IC206
FF4147 (UCS2 LIBRA, TX49) and IC351 (256 Mbit ×32 SDRAM and 8 MB flash).
The SDRAM holds 32 MiB in total. The code only exposes declared spans.
IC103 provides a 14-bit path from the CCD on p. 29. IC301 is the M66591GP
on p. 34. SW653 shares the OK/BACK/F network and SW664 provides the command
dial phases on p. 35. These circuits are outside the CPU model.

[Full F810](F810.md) tests the ordered startup reads and writes at
`0xFF124000`, `0xFF12402C`, `0xFF116050` and `0xB0200060`. Register
widths and tests come from the relocated code at `0x800002EC`. No physical
key, analog voltage, reset state or precise timing is assigned. USB tests
start with an internal request already in RAM and finish before transport.
There is no physical USB, card or flash writer for this target.

## C-720 Ultra Zoom

The original repair drawings are in `I_Others_V1.pdf`, SHA-256
`b84f9c2bc102ab4873fac9030af17053871f1efc19136cedab6843b86fd53ceb`.
Sheet numbers equal PDF page numbers. The [C-720 guide](C720UZ.md) identifies
the exact E and S binaries. Numeric addresses below come from those images.

| Sheet | Physical observation | Emulator boundary |
|---|---|---|
| I-2 and I-5 | U900 is marked ST20DC2. SM control, flash, SDRAM and the sub-CPU have separate connections. | C1 instructions run with an explicit workspace. Boot table initialization and application scatter are separately bounded. |
| I-7 | U1101 and U1102 share SDRAM control and use separate data lines. | Only fixture RAM spans are exposed. A zero-filled span does not establish hardware reset state. |
| I-5 and I-8 | U900 D4 SMCLE, A1 SMCE, B1 SMALE, B2 SMRB and SMAD0–7 connect to the card circuit. J1400 pins 2, 3, 4, 19, 20 and 21 carry CLE, ALE, WE, R/B, RE and CE. | Original code at 0x4008cb2c uses 0x2008001c to select command or address, then 0x20080020 to transfer data. |
| I-9 | U1300 28F160B3 and U1200 M66291GP share data lines and have distinct chip selects. U1300 pins 11, 12, 26 and 28 are WE, RESET, CE and OE. | The flash ID and split decode are modeled from S0031001. U1200 uses halfword transfers from 0x40100000. |
| I-9 | U1200 pins 3, 4 and 5 are D−, D+ and VBUS. Pins 44, 42 and 41 carry CS, RD and INT0. | No electrical, attach, interrupt or clock model. The isolated FIFO tests use the stock setup routine and host latches. |

### Transfer evidence

The SmartMedia fixture checks reset FF and read 00, column zero and two or
three row bytes, followed by callback selection and a 512+16 DMA request.
The host provides the ready transition and data. Stock code at 0x4008d008
reads the spare bytes. The 0x4008cc5c path uses the data status byte and the
0x20080058 register. The host converts a single-bit difference against the
independent SmartMedia ECC oracle into a syndrome for each 256-byte half.
The guest changes the data and must match the oracle. Ambiguous block maps
and uncorrectable pages stop before any media repair.

U1200 endpoint setup at 0x4007dc30 uses the address table at 0x4007dd2c.
The helpers access 0x40100044 with control at 0x40100040 and 0x40100042.
The odd-byte write changes width selection and restores it. Transfer lengths
and surrounding canaries are checked. Neither the host request mock nor these
FIFO routines establish real USB interoperability.

Repair method D-2, SHA-256
`54f424c8161c04163b5d010c326ffb9ab4f71645c98b3aeb450a7992900c4f1b`,
documents the update LED. Adjustment method C-3 and C-6, SHA-256
`83c9cf34e1730fd2e792494d6031103c37fd06b9135617b4c81f970f0405c705`,
describe the mini-B connection and the adjustment utility's USB open and
close controls. The harness never runs that installer.

## Nikon CompactFlash

The COOLPIX 2500 repair manual CA2 drawing E14 (PDF page 37) identifies IC101 MB86838PBT2-G, IC102 KS6M1U1580CBP and CN141 with FD[0:15]. The COOLPIX 4500 CA3 drawing E16 (PDF page 43) identifies IC101 MB86838PBT2, IC102 KS6M1U1568CBP, CN141 FD[0:15] and address and control signals. The drawings establish a 16-bit CompactFlash path. Firmware establishes the following addresses. The register behavior is an emulator model. These sources do not establish physical timing.

| Local reference | SHA-256 |
|---|---|
| 2500 repair manual | `9d035317b8573903ca7a327abb451b0ca6fb052157ef7c133b77d9404375d993` |
| 4500 repair manual | `56e231baf8b3ca719cfc30b2a1710df83f8a9ef81f4ab1cef2ed263e825d2559` |

| Driver operation | E2500 | E4500 |
|---|---|---|
| Feature setup fragment | 0x20E98 | 0x24F94 |
| Read sectors (LBA, RAM address, count) | 0x210D4 | 0x25180 |
| Wait for ready | 0x21D5C | 0x25E2C |
| IDENTIFY (RAM address) | 0x21E8C | 0x25F5C |
| Configuration word initialized to zero | 0x047EA9E4 | 0x04FEA9F8 |
| Timing helper replaced at entry | 0x2C840 | 0x30700 |
| ASI cache helper replaced at entry | 0x11EF4 | 0x11EB0 |
| Masked word access at 0xA0042C | 0x13ABC | 0x13B30 |

The ready loop reads bit 1 at `0xA00E04` and busy bit 7 of the halfword at `0x0800001E`. The model supplies one busy poll per data phase and status 0x50 or 0x58. The negative IDENTIFY case supplies 0x51 and expects return 8 with the output untouched. The normal case writes 0xEC to `0x0800001C` and reads 256 halfwords at `0x08000002`. The guest swaps the bytes. The identity block contains synthetic words and the fixture sector count.

The word writes to offsets 8 and 0x10 in the CF aperture encode the count and 24-bit sector address. Command 0xE020 starts a read. Register stores to 0xA00E20, 0xA00E28, 0xA00E24 and 0xA00E2C configure the transfer. Host DMA copies one sector into the fixture buffer, then reports bit 16 and requires the guest acknowledgement. The verified driver can request 1 to 255 consecutive sectors. The model checks the LBA, count, buffer bytes, both guards, status, restored SP and helper sequencing. It refuses unauthorized commands, unsupported registers, widths, destinations and phases. A failed board cannot be reused.

NativeBlocks intercepts only the two listed helpers at checked call sites and resumes after the original call and delay slot. Timing arguments are 14/0xB3B or 19/0xF00. The cache helper has no modeled effect. The CLI uses the parent process watchdog for fragmented reads. Direct library calls retain per-segment watchdogs by default. The separate word mask fixture starts at 0xA55A00F0 and verifies the masked result 0xA55A0017. This observation does not assign a physical display function to the Nikon word. The Olympus write-only register remains unchanged.

## GUI rendering

The `gui` command starts at the update notice with state 2. A V3.9.1 run initializes RAM from the zero/copy records, uses strict memory access checks and compares all framebuffer bytes to the reference digest in `c2re/gui.py`. The original reference buffers were independently composed from glyph data and positions. The two Olympus builds give the same framebuffer. The C-2 stores 460 by 240 slots, five three-bit indices per halfword, with a 184-byte stride. Nikon stores 384 by 240 slots, eight four-bit indices per word, with a 192-byte stride. Both are software layouts.

| Image | UI entry | RAM records | Helpers returning zero |
|---|---|---|---|
| Global | 0x72CF4 | 0xF7EF8 | 0x6CDD0, 0x6A830, 0x6D334 |
| Japan | 0x72B84 | 0xF7E70 | 0x6CC60, 0x6A6C0, 0x6D1C4 |
| E2500 | 0xA127C | 0x19EF40 | 0x88EF4 |
| E4500 | 0xE38D4 | 0x1EB440 | 0x1D520, 0xA34AC, 0x17ECC |

The C-2 drawing fixture substitutes signed division and remainder with truncation toward zero and rejects zero divisors and signed overflow. It requires the display-enable store. Nikon uses English and an upright orientation. On the 2500, the host requests refresh of the 9 by 30 grid at 0x047DF248 using the native cell helpers 0x120F4 and 0x11F58. The 4500 draws directly. Pictures use a host grayscale palette. Each result records its helper calls, identity and framebuffer digest.

## Olympus C-2

The C-2 has a separate initialized board with strict register access, a read-only SmartMedia device and an independent 1 MiB application NOR model. The six [supported registers](c2re/hardware.py) cover display enable, storage dispatch, phase selection, two card signals and byte transfer. Unknown device accesses fail. SmartMedia logic uses 512-byte data pages with 16-byte spare areas. A logical disk supplied to the model receives synthetic mapping, spare bytes and ECC. A raw NAND image supplies those bytes itself.

The firmware update check runs the RAM-resident worker on a copy of the modeled NOR. Capture runs service queue checks and accepts host-supplied ten-bit samples. Playback can exercise native metadata parsing and uses host pixel decoding. The C-2 schematic dependency and remaining execution limits are documented in [validation](../VALIDATION.md).
