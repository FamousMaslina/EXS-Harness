# Full V3.5 hardware coverage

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

The `gui` command starts at the update notice with state 2. A V3.5 run initializes RAM from the zero/copy records, uses strict memory access checks and compares all framebuffer bytes to the reference digest in `c2re/gui.py`. The original reference buffers were independently composed from glyph data and positions. The two Olympus builds give the same framebuffer. The C-2 stores 460 by 240 slots, five three-bit indices per halfword, with a 184-byte stride. Nikon stores 384 by 240 slots, eight four-bit indices per word, with a 192-byte stride. Both are software layouts.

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
