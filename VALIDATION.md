# Validation and limits

Standard V1.5 and Full V3.5 were tested with 64-bit Python 3.13 and Unicorn 2.1.4 on Windows. The [evidence record](evidence.json) identifies the firmware inputs by hash and lists the software framebuffer hashes and published PNGs. The two public source manifests cover the files in their individual directories. The development trees include extra internal records and have separate manifest hashes.

## What was measured

- Standard passed 48 contract tests and Full passed 103 with the development fixtures present. Both ran nine native RAW flag parser cases and two checksum scenarios on each of four firmware packages. The one-bit change was applied only to the staged RAM copy.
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
python -B -m unittest discover -s exsharness/c2re -p test_targets.py
python -B -m unittest discover -s exsharness-full/c2re -p test_targets.py
python -B -m unittest discover -s exsharness-full/c2re -p test_compactflash.py
```

The installed-image cases in these modules run only when their inputs are present. To require a particular package, run `info` followed by `routines` for that camera. [Input paths and commands](exsharness-full/CAMERAS.md)

## Additional development fixtures

The historical `doctor` and `suite` workflows exercise the Olympus development environment. Both require the two C-2 stock packages. The doctor additionally checks Java, Ghidra and GNU SPARClite objdump. Full's C-2 device scenarios verify the I-10 to I-15 schematic source at `raw_documentation/ALL_PDFS_ARCH2/I_Others_v1.pdf` against its [pinned digest](exsharness-full/c2re/hardware.py). The complete Full test environment also uses a reference JPEG at `PICT0001.JPG`, a specific damaged sample at `samples/P7090003.JPG` and separate EXSpark development fixtures. These files are external. The custom camera runner, stock GUI command and Nikon drivers work independently of the C-2 device scenarios.

No claim of a complete boot, register-window trap handling, physical flash programming, USB service transport, real-time behavior, LCD color accuracy or native sensor-to-JPEG capture follows from these results.
