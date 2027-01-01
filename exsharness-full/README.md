# EXS-Harness Full V3.9.1

[Konica Minolta DiMAGE Z2](Z2.md) adds an ARM little-endian profile with checked application inputs and bounded routines.

[Release notes](../CHANGELOG.md) · [Offline tests and CPU safeguards](FIXTURES.md)

**Fujifilm FinePix F810** adds little-endian MIPS execution, disassembly,
native ISO label and key lookups, and a negative test for the xD update header.
Full also replays the bootstrap selector, settings restoration, script parser,
service reads and ISO display branches. [F810 commands and limits](F810.md)

**ST20-C1 correction in Standard V1.6.1 and Full V3.6.1.** A taken `CJ`
preserves A, B and C. Earlier versions rotated these registers on both paths,
which could hide errors in capture dispatch and display code. Recheck traces
that use these registers after a taken jump.

**Supported cameras** include Konica Minolta DiMAGE Z2, Fujifilm FinePix F810, Nikon COOLPIX 2500, Nikon COOLPIX 4500,
Olympus CAMEDIA C-2 / D-230 and Olympus CAMEDIA C-720 Ultra Zoom.

**C-720 Ultra Zoom support is experimental.** The ST20-C1 interpreter runs
selected routines from E0031036 and S0031001. The update viewer replays
the card LED commands and progress on a copy of flash memory. It does
not reproduce the camera's LCD. Complete boot, sensor-to-JPEG capture
and physical USB control remain unverified. The bundled Ghidra export
supports SPARC only. [C-720 commands and limitations](C720UZ.md)

[Camera selection, commands and input formats](CAMERAS.md) · [Feature overview](../README.md) · [Validation](../VALIDATION.md)

Run from the repository root with Python 3.11 or newer.

~~~sh
python -m pip install -r exsharness-full/requirements.txt
python -B exsharness-full/exs_cli.py verify
python -B exsharness-full/exs_cli.py profiles
python -B exsharness-full/exs_cli.py --help
~~~

Use a matching camera package or the custom camera option. The source manifest covers this directory and excludes its own JSON file and Python bytecode caches.
