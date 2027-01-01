# EXS-Harness

**Run digital camera firmware offline, one routine at a time.** Trace a button press, read a CompactFlash sector or watch a camera draw its own menus. EXS-Harness supports six cameras across ARM, SPARC, ST20-C1 and MIPS.

[**Download Standard 1.9.1 and Full 3.9.1**](https://github.com/FamousMaslina/EXS-Harness/releases/tag/standard-1.9.1-full-3.9.1) · [Quick start](#quick-start) · [Camera profiles](#camera-profiles) · [Examples](#examples) · [Update log](#update-log)

## DiMAGE Z2 storage and display

Trace a RAW and JPEG pair through the camera's own drive selector and FAT16 file operations. Full now checks the next file number after a cold scan, renders the menu and exercises the battery decoder with all 256 possible controller replies. Sector data and controller replies are simulated.

> [!IMPORTANT]
> **And the FinePix F810?** Its place in EXSpark is still up for debate. 🙂
>
> Work on a compatible firmware update format is ongoing. **ISO 800 at full native resolution and in RAW** has already shown promising results in firmware emulation, supported by circuit-level analysis.*
>
> *Physical capture and image quality remain unverified.*

[Try the Z2 profile](#try-the-z2-profile) · [Z2 experiments](exsharness-full/Z2.md) · [F810 guide](exsharness-full/F810.md) · [Full changelog](CHANGELOG.md)

## Quick start

Use Python 3.11 or newer in a virtual environment. From the repository root, install Full and check its files. For Standard, replace `exsharness-full` with `exsharness`.

```sh
python -m pip install -r exsharness-full/requirements.txt
python -B exsharness-full/exs_cli.py verify
python -B exsharness-full/exs_cli.py profiles
```

### Try it without camera firmware

Create an eight-byte SPARC program that adds two arguments in the return delay slot. Use a fresh filename for `add.bin` if it already exists.

```sh
python -c "open('add.bin','xb').write(bytes.fromhex('81c3e00890020009'))"
python -B exsharness-full/exs_cli.py custom --firmware add.bin --entry 0 --arg 21 --arg 21
```

Open the JSON report at the printed path. **Register `o0` should contain `0x2a`** (42). Use a new output directory for each run.

### Try the Z2 profile

Place your original Z2 1.02 archive at `DIMAGE-Z2/Z2V102.EXE`. Both editions accept the same commands.

```sh
python -B exsharness/exs_cli.py info --camera z2
python -B exsharness/exs_cli.py routines --camera z2
```

Open `report.json` and look for the entry in `z2.movie` with `size_code` 28 and `forced` set to true. The fast setting reports 30 fps, but three parts of the firmware disagree about the frame dimensions.

| Setup | Movie descriptor | Monitor path |
|---|---|---|
| 160 × 120 | 800 × 600 | 1136 × 576 |

The replay exposes the mismatch. It cannot establish a working 800 × 600 recording mode at 30 fps. [How to read the Z2 results](exsharness-full/Z2.md)

## Camera profiles

**Standard** runs selected routines with explicit inputs and stop points. **Full** adds device models and screen, storage and capture experiments. Both editions check stock packages by SHA-256. Supply your own firmware, card images and optional toolchains.

| Camera | CPU | Standard | Full adds |
|---|---|---|---|
| [Konica Minolta DiMAGE Z2](exsharness-full/Z2.md) | ARM little endian | Identify SX745 and trace RAW selection and movie settings | Synthetic FAT16, RAW storage and read-only boot fragments |
| [Olympus CAMEDIA C-2 / D-230](exsharness-full/CAMERAS.md#choose-a-camera) | SPARC | Global and Japan images, RAW flags, checksums, SmartMedia and NOR routines | NAND and ECC, copied flash updates, controls, capture and playback fixtures |
| [Olympus CAMEDIA C-720 Ultra Zoom](exsharness-full/C720UZ.md) | ST20-C1 | Experimental startup memory setup, update replay and USB identity | Startup routines, SmartMedia, USB FIFO, capture packets and JPEG/Exif checks |
| [Fujifilm FinePix F810](exsharness-full/F810.md) | MIPS TX49 subset | Key and ISO lookups, xD header rejection | Boot selection, settings, service replies, automation parser and ISO display |
| [Nikon COOLPIX 2500 and 4500](exsharness-full/CAMERAS.md#choose-a-camera) | SPARC | RAW flag parser and checksums | Native screen drawing, CompactFlash reads, FAT browsing and JPEG previews |

A successful replay covers the selected code and supplied device responses. Complete boot, sensor-to-JPEG capture, physical LCD timing and USB flashing remain outside that evidence.

## Rendered with EXS-Harness

| Olympus C-2 · Open the Scripts menu | Scroll to the ninth entry |
|:---:|:---:|
| ![EXSpark Scripts with the first entry selected](assets/scripts.png) | ![Selection on UG000008.TXT after scrolling](assets/scripts-scrolled.png) |

Full captured both frames from [EXSpark](https://github.com/FamousMaslina/EXSpark) Core V0.2.2 running in the emulator. The filenames are examples. The menu, cursor and scroll position come from the C-2 drawing buffer.

| COOLPIX 2500 · firmware 1.10 | COOLPIX 4500 · firmware 1.30 |
|:---:|:---:|
| ![Nikon 2500 hourglass and update notice](assets/e2500.png) | ![Nikon 4500 hourglass and update notice](assets/e4500.png) |

The two Nikons draw the same warning differently. The 2500 stages a character grid, then the harness requests a refresh through Nikon's cell routines. The 4500 draws strings directly. Both use the camera's own glyphs. The `gui` command runs the screen code without starting an installation.

| C-2 · Olympus update notice | C-2 · EXSpark Features |
|:---:|:---:|
| ![Olympus EXCHANGING screen](assets/c2.png) | ![EXSpark Features with the first feature enabled](assets/features.png) |

These grayscale previews preserve the stored pixel positions. Physical display colors and proportions can differ. [Rendering details and hashes](VALIDATION.md)

## Examples

<details>
<summary><strong>Run a built-in SPARC profile</strong></summary>

Supply the matching [stock package](exsharness-full/CAMERAS.md#choose-a-camera). A stock case never falls back to a custom image.

```sh
python -B exsharness/exs_cli.py routines --camera global
python -B exsharness-full/exs_cli.py gui --camera e2500
python -B exsharness-full/exs_cli.py board --camera e4500 --row 5
python -B exsharness-full/exs_cli.py playback --camera e2500 --card disk.img --index 1
```

The board example reads a synthetic CompactFlash disk. Playback uses a supplied FAT12 or FAT16 image. Nikon's driver issues the sector requests, the emulator supplies the DMA transfer and the host decodes the JPEG. Olympus uses a separate SmartMedia model.

</details>

<details>
<summary><strong>Replay a C-720 Ultra Zoom update</strong></summary>

Supply the [original service ZIP](exsharness-full/C720UZ.md#inputs-and-regions) with E0031036 and S0031001. Open the printed `update.html` to step through the card LED commands and progress on a copy of flash memory. The user run verifies 27 blocks. The boot run verifies nine and stops before restart.

```sh
python -B exsharness-full/exs_cli.py update --camera c720uz
python -B exsharness-full/exs_cli.py update --camera c720uz --system
python -B exsharness-full/exs_cli.py usb --camera c720uz
```

The progress display belongs to the viewer. These examples run offline. Live USB identity queries require an explicit device selection.

</details>

<details>
<summary><strong>Inspect the FinePix F810</strong></summary>

Replace `SU525.bin` with the local path to your original SU-525 service package. See the [F810 guide](exsharness-full/F810.md) for the memory map and limits.

```sh
python -B exsharness/exs_cli.py routines --camera f810 --firmware SU525.bin
python -B exsharness-full/exs_cli.py board --camera f810 --firmware SU525.bin
```

</details>

<details>
<summary><strong>Bring your own camera</strong></summary>

```sh
python -B exsharness-full/exs_cli.py custom --firmware camera.bin
```

This inspects and hashes the file. Set `--base` and `--entry` from your camera's code map to execute a known routine. Configure the memory and input registers it needs. Unknown peripheral accesses stop execution. Full supports ordered peripheral reads and writes. [Custom memory, arguments and I/O examples](exsharness-full/CAMERAS.md#custom-camera)

</details>

<details>
<summary><strong>Export a SPARC routine with Ghidra</strong></summary>

```sh
python -B exsharness-full/exs_cli.py ghidra --camera e2500 --entries 0x12afe8
```

The headless integration verifies the image range and SHA-256, exports C, assembly and diagnostics, then checks the entry bytes with GNU SPARClite objdump. On Windows, point `EXS_GHIDRA_HOME` at Ghidra, `EXS_BCC_BIN` at the directory containing `sparc-gaisler-elf-objdump.exe` and `JAVA_HOME` at a compatible JDK. The bundled export supports SPARC only.

</details>

## Reproducing earlier results

A taken ST20-C1 `CJ` preserves A, B and C. Versions 1.6 and 3.6 rotated them on both paths. Recheck dependent capture and display traces with 1.6.1 / 3.6.1 or later. [Full 3.7 script compatibility](CHANGELOG.md#research-compatibility)

## Update log

### Standard 1.9.1 and Full 3.9.1

**1 January 2027** · [Release notes](https://github.com/FamousMaslina/EXS-Harness/releases/tag/standard-1.9.1-full-3.9.1) · [Validation](VALIDATION.md)

Both editions protect output paths when the installation and input workspace are separate. The ARM runner clears cached translations before each fragment so a shorter run stops at its requested address. Four more DiMAGE Z2 applications are recognized.

Full follows the native Z2 drive 11 dispatcher and tests paired RAW and JPEG saves, cold directory scans, menus, focus indicators and battery decoding. It also adds Olympus C-720UZ gain, input and preview checks and FinePix F810 RAW setup and recognition tests.

The development runs recorded 479 passes and six expected failures. All 34 compared binary outputs matched. The C-2 single-CPU storage return remains unsupported, two direct ARM tests retain the Unicorn 2.1.4 overrun, and three C-720UZ exposure metadata cases await converter initialization. The ARM workaround passed on both editions.

The source package contains no firmware, card images or camera captures. Some checks require separately supplied inputs. Emulated transfers do not establish hardware behavior.

### Standard 1.9 and Full 3.9

**29 December 2026** · [Release notes](https://github.com/FamousMaslina/EXS-Harness/releases/tag/standard-1.9-full-3.9) · [Detailed changes](CHANGELOG.md) · [Validation](VALIDATION.md)

- **Both editions** add the first ARM profile, protect output folders against Windows path aliases, detect changed disassembly inputs and handle late startup signals correctly.
- **DiMAGE Z2 in Full** adds 69 simulated storage cases and 14 reset decisions. The experiments stop before either flash programming routine.
- **C-720 Ultra Zoom in Full** traces shutter requests through two preview pauses, tests interrupted focus labels and compares ISO 50 and 100 gain commands.
- **FinePix F810 in Full** adds optional memory checks during xD initialization and missing-file handling.

**120 Standard checks passed · 185 Full checks passed · 1 expected failure.** All 134 development opt-in checks passed with external inputs. All 34 compared binary outputs matched the previous release.

The C-2 single-CPU storage wrapper still loses its caller frame. Strict mode continues to fail. The [known limitations](CHANGELOG.md#compatibility-and-remaining-limits) explain which results still depend on simulated hardware.

[Standard guide](exsharness/CAMERAS.md) · [Full hardware coverage](exsharness-full/HARDWARE.md) · [EXSpark](https://github.com/FamousMaslina/EXSpark) · [Back to top](#exs-harness)
