# EXS-Harness
<!-- cfh-7Ygp5Z6tg03SADi7v823Y26WJxux8AQi -->
**Firmware analysis and partial board emulation for SPARC, ST20-C1 and MIPS cameras.**
Run original routines, inspect memory and follow device transfers from a known starting state.

**Supported cameras** include Fujifilm FinePix F810, Nikon COOLPIX 2500, Nikon COOLPIX 4500,
Olympus CAMEDIA C-2 / D-230 and Olympus CAMEDIA C-720 Ultra Zoom.

**Fujifilm FinePix F810** adds little-endian MIPS execution, disassembly,
native ISO label and key lookups, and a negative test for the xD update header.
Full also replays the bootstrap selector, settings restoration, script parser,
service reads and ISO display branches. [F810 commands and limits](exsharness-full/F810.md)

**C-720 Ultra Zoom support is experimental.** The ST20-C1 interpreter runs
selected routines from E0031036 and S0031001. The update viewer replays
the card LED commands and progress on a copy of flash memory. It does
not reproduce the camera's LCD. Complete boot, sensor-to-JPEG capture
and physical USB control remain unverified. The bundled Ghidra export
supports SPARC only. [C-720 commands and limitations](exsharness-full/C720UZ.md)

EXS-Harness made [EXSpark on the Olympus C-2](https://github.com/FamousMaslina/EXSpark) possible. It let EXSpark replay button presses, inspect the camera's drawing buffer and test storage and update code before trying changes on a camera.

[Quick start](#quick-start) · [Camera profiles](exsharness-full/CAMERAS.md) · [Hardware coverage](exsharness-full/HARDWARE.md) · [Validation](VALIDATION.md)

**ST20-C1 correction in Standard V1.6.1 and Full V3.6.1.** A taken `CJ`
preserves A, B and C. Earlier versions rotated these registers on both paths,
which could hide errors in capture dispatch and display code. Recheck traces
that use these registers after a taken jump.

## Feature overview

| Feature | Standard V1.7 | Full V3.7 |
|---|---|---|
| Fujifilm FinePix F810 | TX49 subset, stock key and ISO controls, xD header check | Adds boot selection, settings, service replies, automation parser and ISO display branches |
| SPARC32 big-endian execution | Calls, arguments, RAM, stop points and verified returns | Same execution tools |
| Custom camera | Raw binaries or validated update containers at a chosen address | Adds ordered peripheral reads and writes |
| SPARC Ghidra integration | Headless decompilation, C and assembly exports, verified image mapping | Same exports and independent GNU SPARClite decoding |
| SPARC stock firmware | C-2 Global and Japan, COOLPIX 2500 and 4500 | Same four images, plus screen rendering |
| Olympus CAMEDIA C-720 Ultra Zoom | ST20-C1 execution, disassembly, memory initialization, copied NOR update and USB identity tools | Adds startup, SmartMedia, USB FIFO, capture packet and JPEG/Exif checks |
| Olympus C-2 | RAW flag and checksum checks, SmartMedia and NOR routine tests | SmartMedia NAND and ECC, copied NOR updater, controls, capture and playback fixtures |
| Nikon COOLPIX | Native RAW flag parser and checksum checks | CompactFlash identification, sector reads, FAT browsing and JPEG previews |

Both editions run selected firmware routines from a defined starting state. Full models specific devices. Complete camera boot, physical sensor acquisition, real-time panel output and USB flashing are outside the current scope.

## Rendered with EXS-Harness

### Nikon COOLPIX · stock firmware

| COOLPIX 2500 · 1.10 | COOLPIX 4500 · 1.30 |
|:---:|:---:|
| ![COOLPIX 2500 stock hourglass and update notice](assets/e2500.png) | ![COOLPIX 4500 stock hourglass and update notice](assets/e4500.png) |

The two cameras draw the same warning in different ways. The 2500 stages a character grid. EXS-Harness requests a refresh through Nikon's cell routines. The 4500 draws strings directly. Both use the camera's own glyphs. The `gui` command runs the screen code without starting a firmware installation.

### Olympus C-2 · stock and custom interfaces

| Olympus firmware · update notice | EXSpark Core V0.2.2 · Scripts |
|:---:|:---:|
| ![C-2 stock EXCHANGING notice](assets/c2.png) | ![EXSpark script list rendered on the emulated C-2](assets/scripts.png) |
| **EXSpark · Features** | **EXSpark · navigating the list** |
| ![EXSpark features menu](assets/features.png) | ![EXSpark script selection after scrolling](assets/scripts-scrolled.png) |

Full captured these software framebuffers during offline execution. The EXSpark previews use a development Core with example filenames. The previews preserve stored pixel positions and use grayscale for readability. Physical LCD colors and aspect ratios can differ. [Rendering details and hashes](VALIDATION.md)

## Quick start

Use a virtual environment with Python 3.11 or newer. From the repository root, install the dependencies for the edition you want.

```sh
python -m pip install -r exsharness-full/requirements.txt
python -B exsharness-full/exs_cli.py verify
python -B exsharness-full/exs_cli.py profiles
```

For Standard, replace `exsharness-full` with `exsharness`. Use a new output directory for each run. Each command prints the path to its JSON report. The repository includes no camera firmware, card dumps, service manuals or external toolchains.

### Try it without camera firmware

This eight-byte SPARC example adds two arguments in a return delay slot. The result appears in register `o0` as `0x2a` (42).

```sh
python -c "from pathlib import Path; Path('add.bin').open('xb').write(bytes.fromhex('81c3e00890020009'))"
python -B exsharness-full/exs_cli.py custom --firmware add.bin --entry 0 --arg 21 --arg 21
```

### Inspect the FinePix F810

With an original SU-525 service package, run these checks from the repository root.
Use the actual local path in place of `SU525.bin`. The [F810 guide](exsharness-full/F810.md)
covers the memory map, supported hardware and limitations.

~~~sh
python -B exsharness/exs_cli.py routines --camera f810 --firmware SU525.bin
python -B exsharness-full/exs_cli.py board --camera f810 --firmware SU525.bin
~~~

### Bring your own camera

```sh
python -B exsharness-full/exs_cli.py custom --firmware camera.bin
```

This inspects and hashes the file. Set `--base` and `--entry` from your camera's code map to execute a known routine. Configure the memory and input registers it needs. Unknown peripheral accesses stop execution. [Custom memory, arguments and I/O examples](exsharness-full/CAMERAS.md#custom-camera)

### Replay the C-720 Ultra Zoom update

Supply the [original service ZIP](exsharness-full/C720UZ.md#inputs-and-regions).
Open the printed `update.html` to step through the recorded events. The user
run verifies 27 blocks. The boot run verifies nine and stops before restart.

```sh
python -B exsharness-full/exs_cli.py update --camera c720uz
python -B exsharness-full/exs_cli.py update --camera c720uz --system
python -B exsharness-full/exs_cli.py usb --camera c720uz
```

All three commands run offline. Live USB identity queries require an explicit
device selection. No command installs camera firmware.

### Run a built-in SPARC profile

Supply the matching [stock package](exsharness-full/CAMERAS.md#choose-a-camera) for each command you use. Each profile checks the exact package SHA-256. A stock case never falls back to a custom image.

```sh
python -B exsharness/exs_cli.py routines --camera global
python -B exsharness-full/exs_cli.py gui --camera e2500
python -B exsharness-full/exs_cli.py board --camera e4500 --row 5
python -B exsharness-full/exs_cli.py playback --camera e2500 --card disk.img --index 1
```

The Nikon board example reads a synthetic CompactFlash disk. Playback reads a supplied logical disk image with FAT12 or FAT16. The original Nikon driver issues the read commands. The emulator supplies the DMA transfer and the host decodes the JPEG. Olympus uses a separate SmartMedia model.

### Inspect a SPARC routine with Ghidra

```sh
python -B exsharness-full/exs_cli.py ghidra --camera e2500 --entries 0x12afe8
```

The **Ghidra headless integration** imports the selected image, verifies its address range and SHA-256, then exports C, assembly and diagnostics for the requested functions. It also checks the entry bytes with GNU SPARClite objdump. On Windows, set `EXS_GHIDRA_HOME` to the Ghidra installation, `EXS_BCC_BIN` to the directory containing `sparc-gaisler-elf-objdump.exe`, and `JAVA_HOME` to a compatible JDK. These tools are optional for routine execution.

[Standard guide](exsharness/CAMERAS.md) · [Full guide](exsharness-full/CAMERAS.md) · [Test coverage and requirements](VALIDATION.md) · [EXSpark](https://github.com/FamousMaslina/EXSpark)
