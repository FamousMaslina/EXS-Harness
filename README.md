# EXS-Harness
<!-- cfh-7Ygp5Z6tg03SADi7v823Y26WJxux8AQi -->

**Run digital camera firmware offline, one routine at a time.** Trace a button press, read a CompactFlash sector or watch the camera draw its own menus. EXS-Harness supports five cameras across SPARC, ST20-C1 and MIPS.

[Quick start](#quick-start) · [Camera profiles](#camera-profiles) · [Examples](#examples) · [Hardware coverage](exsharness-full/HARDWARE.md) · **[Full 3.8 update log](#full-38-update-log)**

| Olympus C-2 · Open the Scripts menu | Scroll to the ninth entry |
|:---:|:---:|
| ![EXSpark Scripts with the first entry selected](assets/scripts.png) | ![Selection on UG000008.TXT after scrolling](assets/scripts-scrolled.png) |

Full captured both frames from [EXSpark](https://github.com/FamousMaslina/EXSpark) Core V0.2.2 running in the emulator. The filenames are examples. The menu, cursor and scroll position come from the C-2 drawing buffer.

## Standard 1.8 and Full 3.8

[**Download both editions**](https://github.com/FamousMaslina/EXS-Harness/releases/tag/standard-1.8-full-3.8) · [Validation results](VALIDATION.md) · [Optional Full tests](exsharness-full/FIXTURES.md)

Both editions record CPU workarounds in JSON, check for stack corruption on return and improve Windows path handling. New offline tests follow C-2 gain commands, C-720UZ autofocus, FinePix F810 controls and Nikon CompactFlash reads.

**112 Standard checks passed · 177 Full checks passed · 1 expected failure.** The C-2 storage wrapper still loses its caller on a single emulated CPU.

**[What’s new in Full 3.8 →](#full-38-update-log)** · [Test results and timings](CHANGELOG.md#validation) · [Known limits](CHANGELOG.md#blocked)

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

## Camera profiles

**Standard** runs and disassembles routines with explicit inputs and stop points. **Full** adds device models and screen, storage and capture experiments. Both editions check stock packages by SHA-256. Supply your own firmware, card images and optional toolchains.

| Camera | CPU | Standard | Full adds |
|---|---|---|---|
| [Olympus CAMEDIA C-2 / D-230](exsharness-full/CAMERAS.md#choose-a-camera) | SPARC | Global and Japan images, RAW flags, checksums, SmartMedia and NOR routines | NAND and ECC, copied flash updates, controls, capture and playback fixtures |
| [Olympus CAMEDIA C-720 Ultra Zoom](exsharness-full/C720UZ.md) | ST20-C1 | Experimental startup memory setup, update replay and USB identity | Startup routines, SmartMedia, USB FIFO, capture packets and JPEG/Exif checks |
| [Fujifilm FinePix F810](exsharness-full/F810.md) | MIPS TX49 subset | Key and ISO lookups, xD header rejection | Boot selection, settings, service replies, automation parser and ISO display |
| [Nikon COOLPIX 2500 and 4500](exsharness-full/CAMERAS.md#choose-a-camera) | SPARC | RAW flag parser and checksums | Native screen drawing, CompactFlash reads, FAT browsing and JPEG previews |

A successful replay covers the selected code and supplied device responses. Complete boot, sensor-to-JPEG capture, physical LCD timing and USB flashing remain outside that evidence.

## Rendered with EXS-Harness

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

## Full 3.8 update log

**29 December 2026**

Full 3.8 expands offline testing across all five cameras. Some optional replays require research inputs outside the public distribution.

- **Olympus C-2 / D-230** — Compare gain commands, ISO limits and SmartMedia transfers across Global and Japan firmware. Test the SDK marker, USB session and card presence independently. The EXSpark high-ISO menu replay used separate development fixtures.
- **Olympus C-720 Ultra Zoom** — Follow autofocus through two preview pauses, stale focus scores and canceled searches. The optional USER 1.030 profile also covers manual focus, display overlays, exposure and JPEG retries. USER 1.036 remains the default.
- **Fujifilm FinePix F810** — Replay xD confirmation screens, compare service and update version displays, and trace the Drive menu’s ISO 800 size restriction using the camera’s own F action. Calibration tests use synthetic, read-only data.
- **Nikon COOLPIX 2500 and 4500** — Trace CompactFlash reads, test a card that stays busy and compare firmware-drawn update notices. Playback checks now cover 1,265 native sector reads per camera, with the host handling FAT and JPEG decoding.

### Diagnostics shared with Standard 1.8

- **CPU safeguards** — JSON reports identify SPARC and MIPS workarounds. The runner stops with a named error when it detects an unsafe result. The underlying Unicorn defects remain open.
- **Windows paths and timeouts** — Mapped drives and UNC paths use consistent file identities. Startup and execution have separate time limits. Live testing over SMB is still pending.

**Full 3.8 validation** — 177 checks passed, 85 additional opt-in checks passed and all 34 compared binary outputs matched. The one expected failure is the C-2 single-CPU storage wrapper, which still loses its caller frame.

[Detailed changelog](CHANGELOG.md) · [Standard guide](exsharness/CAMERAS.md) · [Full guide](exsharness-full/CAMERAS.md) · [Validation](VALIDATION.md) · [EXSpark](https://github.com/FamousMaslina/EXSpark) · [Back to top](#exs-harness)
