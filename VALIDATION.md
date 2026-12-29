# Validation and limits

Standard 1.9 and Full 3.9 were tested with 64-bit Python 3.13 and Unicorn 2.1.4 on Windows. The [evidence record](evidence.json) identifies the firmware inputs by hash and lists the software framebuffer hashes and published PNGs. The two public source manifests cover the files in their individual directories. The development trees include extra internal records and have separate manifest hashes.

The [joint update log](CHANGELOG.md#regression-results) gives suite timings and outstanding limitations. The [Standard](exsharness/FIXTURES.md) and [Full](exsharness-full/FIXTURES.md) fixture guides describe optional checks. The 134 development checks include a C-2 profile replay with external calibration and build inputs. Its private adapter and test are excluded from this distribution. Full also includes reference-dependent C-720UZ tests whose input reports are separate.

## Release comparison

The original 290 contract results were preserved, including the expected C-2 failure. Both editions added eight Windows checks each. All 34 compared binary outputs matched. The development opt-ins increased from 101 to 134. Counts include private inputs and the separate C-2 shared-profile integration.

| Suite | Previous wall time | Pre-version wall time |
|---|---:|---:|
| Standard | 40.705 s | 34.096 s |
| Full | 269.603 s | 268.242 s |

The final Full run took 311.135 seconds while other tests were running. With the suite running alone, the harness measured 272.858 seconds versus 269.470 seconds on the previous version. Harness times exclude startup. These single runs do not establish a performance improvement.

## DiMAGE Z2

Stock, tester13 and V0.1 were checked against exact application hashes. The 69 media cases used synthetic sectors. Fourteen reset decisions came from one post-install image with host-controlled inputs. No physical recovery procedure was tested. See [Z2 input requirements](exsharness-full/Z2.md).

## FinePix F810

Both public editions ran 13 [stock F810 controls](exsharness-full/F810.md)
with the external SU-525 package. The standalone regressions also cover
64-bit arithmetic, delayed stores, aliasing, little-endian RAM, mapping
boundaries and budgets. A taken target must increment exactly once after
a store in a delay slot. Unicorn 2.1.4 can duplicate this target with
memory hooks or virtual translation. The runner avoids these combinations.

Full additionally passed eight ordered startup cases, four settings
restorations, three service dispatch cases, script parsing and 24 sensitivity
display cases. One diagnostic stops before an unavailable flash copy.
The camera's xD parser rejects the supplied service package type at its
first check. No file was installed on hardware.

## C-720 Ultra Zoom

Standard 1.6 and Full 3.6 failed four taken `CJ` cases. The corrected interpreter
preserves the stack on a taken jump and rotates it on fall-through. The
regressions cover forward, backward and zero offsets, 32-bit address wrap,
the workspace pointer, instruction count and trace. The public C-720 tests
passed all 16 cases in Standard and all 20 in Full with the external inputs.
Eleven in each edition run without camera files. A separate sweep checked
all 528 one- and two-byte CJ encodings at three start addresses with four
initial A values. Each edition passed all 6,336 combinations.

The [C-720 profile](exsharness-full/C720UZ.md) checks two original files
and all 50 initialization records. Quick and full-loop update replays
produced identical 2 MiB array hashes. The user run reached the card LED
blink command. The boot run stopped at the restart entry. File delivery,
sub-CPU replies and flash timing are simulated.

Full exercised nine USB FIFO sizes, SmartMedia read setup, data correction,
a capture packet and JPEG header and thumbnail parsing. The host supplies DMA,
the ECC syndrome, sensor input and preview pixels. The Windows and PyUSB
identity transports have offline tests only. No physical camera was used.

## SPARC checks and combined test totals

- Standard passed 120 contract tests. Full passed 185 with one expected failure. Both ran nine native RAW flag parser cases and two checksum scenarios on each of four firmware packages. The one-bit change was applied only to the staged RAM copy.
- Both Nikon profiles completed CompactFlash IDENTIFY, expected error handling, ready polling, sector transfer and a masked register update. Both drivers read a 633,230-byte JPEG through a fragmented FAT16 test disk. Each result matched the original JPEG byte for byte. The host supplied the disk and DMA, parsed the file system and decoded the JPEG.
- Full ran the update-notice drawing routines from each firmware without entering the programming worker. All four software buffers matched reference hashes. The 2500 uses a host-requested grid refresh. See [the rendering and device contracts](exsharness-full/HARDWARE.md).
- The custom Olympus menus in the gallery came from the Full EXSpark integration run with EXSpark Firmware V1.4.2 and Core V0.2.2. These previews show native drawing under controlled input and file fixtures. They illustrate a development interface and have no dependency on a live camera.
- The C-2 copied NOR and capture fixture outputs matched the prior Full release. One deeper C-2 storage-wrapper path still fails on a single emulated CPU. The normal suite verifies this known limitation. The strict command `integration --require-single-cpu` deliberately fails until it is resolved.
- Ghidra headless exports completed for both Nikon images and a small custom binary at a different load address. Review decompiled C against the exported instructions.
- Standalone source checks covered both editions with no camera files. They exercised the eight-byte custom routine, input rejection, stop behavior and memory limits. Full also checked scripted peripheral reads and writes.

## Run without camera assets

Install the edition's requirements and run from the project root.

```sh
python -B exsharness/exs_cli.py verify
python -B exsharness-full/exs_cli.py verify
python -B -m unittest discover -s exsharness/c2re -p "test_c720*.py"
python -B -m unittest discover -s exsharness-full/c2re -p "test_c720*.py"
python -B -m unittest discover -s exsharness/c2re -p test_targets.py
python -B -m unittest discover -s exsharness-full/c2re -p test_targets.py
python -B -m unittest discover -s exsharness-full/c2re -p test_compactflash.py
```

The installed-image cases in these modules run only when their inputs are present. To require a particular package, run `info` followed by `routines` for that camera. [Input paths and commands](exsharness-full/CAMERAS.md)

Full's separate `test_backend.py` module needs the Global C-2 image for its division helper checks. The F810 parser check needs the original SU-525 package at `fw/f810/SU525.bin`. Set `EXS_WORKSPACE` to an external input root if you keep these files outside the checkout.

## Additional development fixtures

The historical `doctor` and `suite` workflows exercise the Olympus development environment. Both require the two C-2 stock packages. The doctor additionally checks Java, Ghidra and GNU SPARClite objdump. Full's C-2 device scenarios verify the I-10 to I-15 schematic source at `raw_documentation/ALL_PDFS_ARCH2/I_Others_v1.pdf` against its [pinned digest](exsharness-full/c2re/hardware.py). The complete Full test environment also uses a reference JPEG at `PICT0001.JPG`, a specific damaged sample at `samples/P7090003.JPG` and separate EXSpark development fixtures. These files are external. The custom camera runner, stock GUI command and Nikon drivers work independently of the C-2 device scenarios.

No claim of a complete boot, register-window trap handling, physical flash programming, USB service transport, real-time behavior, LCD color accuracy or native sensor-to-JPEG capture follows from these results.
