# Camera profiles and custom firmware

[Konica Minolta DiMAGE Z2](Z2.md) adds an ARM little-endian profile with checked application inputs and bounded routines.

For `--camera f810`, see the [FinePix F810 MIPS guide](F810.md).

For `--camera c720uz`, use the separate [ST20-C1 guide](C720UZ.md).
The SPARC mappings, arguments and Ghidra setup below apply only to the
older profiles.

## SPARC profiles

EXS-Harness runs 32-bit big-endian SPARC routines offline. Standard V1.9.1 and Full V3.9.1 share the same image checks and CPU runner. Full adds hardware models. Start from the repository root with Python 3.11 or newer and install the requirements for the edition you are using. Use `python -B` to keep caches out of the source tree. The examples below use Full. For the shared commands, substitute `exsharness/exs_cli.py` for `exsharness-full/exs_cli.py` to use Standard.

## Choose a camera

`profiles` lists the paths and hashes. `present` checks file existence only. `info` validates the selected package, reports its SHA-256 and shows where the payload maps. Provide your own original firmware. Each profile is independent. A COOLPIX command needs only the matching Nikon firmware. The historical C-2 integration suite has additional prerequisites.

| Selector | Camera | Model and revision | Default package |
|---|---|---|---|
| `global` | Olympus C-2 / D-230 | SR973 v973u-75 | `fw/OLYMPUS_C-2/C-2/Firmware v973u-75/Firmware.bin` |
| `japan` | Olympus C-2 Japan | SR973 v973-75 | `fw/OLYMPUS_C-2/C-2/Firmware v973-75/Firmware.bin` |
| `e2500` | Nikon COOLPIX 2500 | SX585 v585-76, 1.10 | `fw/e2500/firmware.bin` |
| `e4500` | Nikon COOLPIX 4500 | SX584 v584-79, 1.30 | `fw/e4500/firmware.bin` |
| `custom` | User-supplied SPARC32 BE camera | Unpinned | Explicit `--firmware` path |

The four stock packages have a 96-byte header and load at `0x10000`. The loader checks model, version, revision, length, byte sum and package SHA-256. A changed image belongs under `custom`. The original extracted Nikon research paths are recognized if the default files are absent. Existing `--region global` and `--region japan` calls continue to work. `--region` and `--camera` select the same profile.

```sh
python -B exsharness-full/exs_cli.py profiles
python -B exsharness-full/exs_cli.py info --camera e2500
python -B exsharness-full/exs_cli.py routines --camera e4500
python -B exsharness-full/exs_cli.py disasm --camera e2500 --start 0x12afe8 --size 136
python -B exsharness-full/exs_cli.py ghidra --camera e4500 --entries 0x1a12d8
```

`routines` checks nine IDs in the stock RAW flag parser and tests the native decimal checksum parser and full payload loop against both the original file and a one-bit change in a RAM copy. The ID test executes native substring calls with a zero calibration override and checks a guarded flag, stack and post-parser stop. The checksum test supplies the preceding file-length result and SUM pointer, then stops at the original success or failure branch. Neither test takes a photo or installs firmware.

| Profile | Parser entry → stop | Flag | SUM entry → accepted / rejected |
|---|---|---|---|
| global | 0x9299C → 0x92A2C | 0x017F001C, word | 0x369CC → 0x36AC8 / 0x36A68 |
| japan | 0x92864 → 0x928F4 | 0x017F001C, word | 0x369CC → 0x36AC8 / 0x36A68 |
| e2500 | 0xBE520 → 0xBE5AC | 0x047F17C0, byte | 0x42AE4 → 0x42BE0 / 0x42B80 |
| e4500 | 0x102B70 → 0x102BF8 | 0x04FF2BBC, byte | 0x49A08 → 0x49AD4 / 0x49AA4 |

## Custom camera

```sh
python -B exsharness-full/exs_cli.py custom --firmware camera.bin
python -B exsharness-full/exs_cli.py run --camera custom --firmware camera.bin --base 0x10000 --entry 0x10400 --arg 7
python -B exsharness-full/exs_cli.py disasm --camera custom --firmware camera.bin --base 0x10000 --start 0x10400 --size 64
```

The first command only inspects the image. For the other commands, substitute the actual link address and a known function entry from your image. There is no assumed reset vector. The short form `custom --firmware camera.bin --entry ...` also executes a routine. Only use firmware you trust. The CPU runs in a separate process with a timeout. This process is not a security sandbox.

- **File layout.** `--format auto` recognizes the LENGTH header family at offset zero, validates the header and starts the payload at VA `0x10000`. A malformed recognized header fails. Other inputs default to flat bytes at address zero. Use `--format raw --skip BYTES --base VA` for a different wrapper. Skipping and mapping are independent. ROM is read/execute only. Maximum file size is 128 MiB. The mapping must fit in 32 bits.
- **Memory.** The default RAM window is 64 KiB at `0x07000000`. One or more `--ram BASE SIZE` options replace it with disjoint 4 KiB aligned ranges up to 128 MiB total. `--stack` sets an 8-byte aligned SP, by default 256 bytes below the end of the first window. Repeat `--data ADDR HEX` to seed bytes and `--read ADDR SIZE` to collect up to 64 KiB of RAM in the report. Repeat `--arg` for unsigned 32-bit o0 through o5.
- **Return.** Without `--stop`, execution is uncounted to a synthetic return sentinel, with a preserved-SP check. `--stop VA` instead requires a counted hook hit before that instruction. `--count` defaults to 100000 in that mode. Instruction hooks can affect indirect returns on Unicorn 2.1.4. The per-call timeout defaults to 1000 ms, configurable with `--timeout-ms` from 1 to 10000. Unknown accesses, invalid bounds and missed stops fail.
- **Reports.** Put `--out NEW_DIRECTORY` before the command to choose the output location. Inspect `report.json`, any child log and the request to reproduce the mapping, register state, execution mode and observed bytes. Keep reports private if they contain sensitive paths, code or data.
- **Tools.** Routine execution needs Unicorn 2.1.4. Disassembly also needs SPARClite-aware GNU objdump. The Ghidra export uses the selected base in both cache identity and project verification and requires the Windows headless tools. Only a valid export is asserted. Review decompiler output against the instruction bytes.

The processor model is Unicorn's Fujitsu MB86904. Real C-2 and COOLPIX hardware uses MB86833 and MB86838 respectively. Privileged ASIs, SPARClite division instructions, deep register windows, interrupts, DMA timing and complete power-on remain limited. Custom firmware never silently inherits a built-in board.
