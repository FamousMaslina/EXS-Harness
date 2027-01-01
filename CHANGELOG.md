# EXS-Harness update log

## Standard 1.9.1 and Full 3.9.1

Both editions protect output paths when the installation and input workspace are separate. The ARM runner clears cached translations before each fragment so a shorter run stops at its requested address. Four more DiMAGE Z2 applications are recognized.

Full follows the native Z2 drive 11 dispatcher and tests paired RAW and JPEG saves, cold directory scans, menus, focus indicators and battery decoding. It also adds Olympus C-720UZ gain, input and preview checks and FinePix F810 RAW setup and recognition tests.

The development runs recorded 479 passes and six expected failures. All 34 compared binary outputs matched. The C-2 single-CPU storage return remains unsupported, two direct ARM tests retain the Unicorn 2.1.4 overrun, and three C-720UZ exposure metadata cases await converter initialization. The ARM workaround passed on both editions.

The source package contains no firmware, card images or camera captures. Some checks require separately supplied inputs. Emulated transfers do not establish hardware behavior.

## Standard 1.9 and Full 3.9

**29 December 2026** · [Z2 commands](exsharness-full/Z2.md) · [Test requirements](VALIDATION.md)

### DiMAGE Z2 joins the camera list

The Konica Minolta DiMAGE Z2 is the sixth camera and the first ARM target in EXS-Harness. Both editions identify three exact SX745 applications and run the still-image selection code. The loader checks the complete file hash as well as the header, payload length and sum. A changed image with the same sum is rejected.

| Input | What the guest did |
|---|---|
| Stock v745-79 | Selected the RAW branch when the service field was 0x123. |
| tester13 and EXS-Z2 V0.1 | Selected that branch at quality 1, corresponding to the Economy setting in this fixture. |
| Stock, forced fast movie mode | Size code 28 produced 160×120 in setup, 800×600 in the descriptor and 1136×576 in the selected monitor path. The conflicting dimensions rule out treating the 30 fps field alone as a working movie mode. |

Run `python -B exsharness/exs_cli.py routines --camera z2` with the original archive available. Inspect `z2.still`, `z2.movie` and `z2.selector_fps_interval` in the resulting JSON. The stock run covers 12 still selections, eight size and rate combinations and five timing selectors.

### Coming soon to mainline EXSpark

The Z2 is getting ready to join [EXSpark](https://github.com/FamousMaslina/EXSpark). In a separate camera test, the experimental V0.1 build produced four Eco+RAW pairs. All four decoded successfully. This release brings the Z2 to the harness. Camera firmware will follow separately.

### Full 3.9 experiments

**Z2 playback and storage.** The new `z2-media` command runs the original file routines against an in-memory FAT16 volume. V0.1 displayed CHECK CARD and made zero sector writes when FAT entry 1 was 0x7FFF. With 0xFFFF it completed the simulated readback and receipt. The 69 cases cover startup, repeated requests, write and close failures, both RAW buffer paths and parser rejection. Both successful saves reproduced the same 5,869,568-byte injected sample.

**Z2 boot fragments.** The new `z2-boot` command replays 14 reset decisions from one post-installation readback. The selector checks two application words and an input bit. The completion marker alone did not choose the destination. Three startup copies, seven controller events, USB descriptors, two high-region records and factory file staging were checked independently. Execution stops before either programming worker. Physical recovery remains unverified. These two Full commands require additional research inputs.

**Olympus C-720 Ultra Zoom.** The USER 1.030 replay follows eight shutter paths. It preserves the repeated request 12 and retains the most recent request and reply timestamps for each stage. The B3 label tests interrupt drawing on either display plane and check that warning pixels survive. The low-gain experiment traces all 29 driver accesses at each setting. The two inputs produced gain codes 91 and 290. Changing the requested sensitivity from 100 to 50 shifted shutter speed or aperture by 247/256 EV in the unclipped metering controls. Manual exposure held both constant. These are command and metering results. Sensor sensitivity and highlight response still need measurement.

**Fujifilm FinePix F810.** Optional instruction auditing checks guest fetches and effective addresses during bounded xD runs. Tests compare all 135 descriptors, follow the missing-file path, exercise cached and uncached aliases, and reject five invalid accesses. The long payload loops and boot copier retain their existing sparse checks. The final 192 KiB of NOR remain outside the simulated programming range.

### Windows fixes in both editions

- Equivalent extended and ordinary drive and UNC paths now resolve to the same source identity. An alternate spelling can no longer bypass the output guard for either edition.
- The launcher compares both the retained and staged inputs after objdump returns. A changed file invalidates the listing even if the decoder exited successfully.
- A readiness lookup that finishes after the startup deadline is reported as a startup timeout. The execution budget stays separate. Live SMB and remote Ghidra verification are pending.

### Regression results

| Development edition | Contract passes | Expected failures | Additional opt-in passes |
|---|---:|---:|---:|
| Standard 1.9 | 120 | 0 | 22 |
| Full 3.9 | 185 | 1 | 112 |

All 34 compared binary artifacts matched the prior release. The C-2 single-CPU storage wrapper still loses its caller frame. Strict integration deliberately exits 1. Both Nikon playback controls recovered their reference JPEG after 1,265 native sector reads each. FAT browsing and JPEG decoding remain host operations.

### Compatibility and remaining limits

Existing commands and result fields remain available. The C-720UZ service profile still defaults to USER 1.036. Ten archived ST20 conditional-jump replays matched on the reviewed Full 3.8 and 3.9 dependencies. Keep older pinned scripts with their original edition.

**Mitigated.** The Unicorn delay-slot, stop, translated-block, register-window, indirect-transfer and division limitations remain. No backend patch is included.

**Partially verified.** Remote Windows behavior, USB disconnect and reset, JPEG reservation under concurrent work, calibrated focus motion, LCD timing, task scheduling, complete xD auditing, F810 gesture and DMA behavior, and Nikon flash geometry require further evidence.

**Blocked.** The C-2 wrapper still needs verified window handling. Full boot, physical recovery, autonomous camera services, timed sensor and card transfers, and native Nikon capture and playback remain outside the tested paths.

**Not started.** None of the items in this review were left unexamined.

---

## Standard 1.8 and Full 3.8

**29 December 2026**

See the [validation results](VALIDATION.md) and [optional Full tests](exsharness-full/FIXTURES.md) for reproduction requirements. The C-2 shared-profile integration uses a separate development build and calibration data. The C-720UZ exposure and JPEG tests require additional reference reports. These inputs are outside the public distribution.

The joint update covers **40 items**. Fourteen were verified, twelve were partially verified, ten were mitigated and four remain blocked. All items were investigated. The count includes separate checks for detecting known CPU defects.

### Camera changes

| Camera | What changed | What the results establish |
|---|---|---|
| Olympus C-2 / D-230 | Paired Global and Japan tests for gain selection, ISO limits, SDK markers, menu packets and SmartMedia transfers. Full adds shared profile and high-ISO replays. | Firmware commands and screen data can be compared independently of sensor sensitivity. The SDK marker, USB session and card presence are separate inputs. |
| Olympus C-720 Ultra Zoom | Full adds optional S0031000 / E0031030 experiments for exposure, JPEG retries, manual focus, overlays and autofocus. Tests cover canceled searches, stale scores and two preview pauses during shutter operation. | The host supplies scores, encoder sizes and scheduling. The default S0031001 / E0031036 service profile is unchanged. |
| Fujifilm FinePix F810 | More SU-525 key, identity and still setup checks. Full exercises xD prompts, synthetic read-only calibration, service screens and the Drive menu's native F action at ISO 800. | Setup and display paths can be compared. A transfer descriptor extends beyond the modeled 32 MiB of RAM, so its target remains opaque. |
| Nikon COOLPIX 2500 and 4500 | Full checks CompactFlash reads, busy timeouts, drawing, flash routine relocation and command addresses. | Both playback controls matched the reference JPEG after 1,265 native sector reads each. The host supplied FAT parsing and JPEG decoding. |

### Windows and diagnostics

Mapped paths and UNC names now share a consistent source identity. The disassembler stages a checked local copy when it needs one. Startup has a separate time budget so a slow launch does not consume the execution timeout. Full allows 180 seconds for remote contract discovery and 60 seconds locally.

The tests exercised simulated shares, forced staging and real local disassembly. **A laptop run over SMB is still pending**, including the Ghidra export and remote timeout behavior.

### CPU safeguards

When a known workaround preserves the result, the JSON report records the strategy in `workarounds`. For example, the [eight-byte SPARC example](README.md#try-it-without-camera-firmware) reports the following in both new editions.

```json
{
  "workarounds": {
    "SPARC instrumented JMPL": "uncounted native mode without instruction hooks"
  }
}
```

An entry identifies the path used. It cannot prove a backend fault occurred. Where the runner detects a risk to correctness it stops with a named diagnostic and a nonzero exit. **Unicorn remains unchanged.** The ten mitigated items cover these related cases.

| Trigger | Harness behavior |
|---|---|
| MIPS delay-slot store | Use direct translation and instruction checks. Refuse unsafe virtual delay slots. |
| MIPS stop with a stale program counter | Require an explicit stop hit and the expected PC. |
| MIPS return into a sparse page | Check the landing instructions and bound the return. |
| Deep SPARC register windows | Check the expected stack pointer where known. Isolate the deep number formatter. |
| SPARC indirect jump under instruction counting | Refuse unsafe counted `JMPL` execution. Use native execution or a checked split where supported. |
| Unsupported SPARClite `divscc` | Identify the instruction at the fault. Only bounded helper cases have substitutions. |
| SPARC execution hook added after translation | Flush cached blocks. Refuse CPU reuse if the flush fails. |

Arbitrary intermediate stack frames and hooks installed on outside Unicorn instances cannot be checked reliably. The depth-seven return control passed and the depth-eight guard fired. Eight regional routine results matched. Earlier deep traces without an independent return check still need individual review.

### Validation

| Edition | Baseline suite | New suite | New results | Additional opt-in passes |
|---|---:|---:|---|---:|
| Standard 1.7 → 1.8 | 28.254 s | 35.312 s | 112 passed | 16 |
| Full 3.7 → 3.8 | 264.979 s | 270.904 s | 177 passed, 1 expected failure | 85 |

All 34 compared Full binary outputs matched byte for byte. The 101 opt-in checks passed on the candidate before versioning. The final source audit confirmed unchanged Python sources for those checks. These are offline results.

The expanded suites took about 7.1 seconds longer for Standard and 5.9 seconds longer for Full. The `doctor` runs rose from 7.336 to 14.055 seconds and from 30.274 to 38.305 seconds respectively. Process and CPU guard tests account for most of the extra time. The original cases alone took 6.106 versus 5.953 seconds for Standard and 28.711 versus 28.795 seconds for Full.

### Partially verified

- **Windows paths, disassembly and watchdogs (3)** — Live mapped-drive and UNC runs, remote Ghidra export and laptop latency remain untested.
- **C-2 USB routing (1)** — Scripted transport leaves disconnects, resets and physical media readiness open.
- **C-720UZ JPEG, focus, display and shutter (4)** — Encoder output, concurrent reservations, lens tracking, panel deadlines and real worker scheduling still need evidence.
- **F810 xD, Drive and still setup (3)** — Sparse workers lack a complete memory access audit. Gesture routing and layout are simulated. DMA completion remains unknown.
- **Nikon flash commands (1)** — Physical erase geometry, status replies and recovery remain unknown.

### Blocked

1. **C-2 single-CPU storage** — The combined wrapper loses its caller frame. Full now rejects unrelated watchdog errors. The isolated dispatcher passes, but `integration --require-single-cpu` still exits 1. A genuine return must restore the frame, copy all 512 bytes and preserve both canaries.
2. **C-2 board behavior** — Missing boot bytes, autonomous controller behavior, power timing, native FAT, display and sensor evidence prevent a complete model.
3. **C-720UZ capture** — Exposure timing, optical completion, sensor behavior and DMA need physical observations.
4. **Nikon reset, capture and playback** — Reset bytes, storage geometry and capture behavior are incomplete. Playback still depends on host services.

Only the first case has a defined success condition and a reproducible failing execution. The other three have checks that document missing evidence. They cannot establish a hardware result to use as an expected output.

### Research compatibility

The active C-720UZ checks cover 21 scripts on **Full 3.7 and 3.8** with six dependency hashes. Nine retained conditional-jump reports matched. The V2.1 B3 report was unavailable for comparison.

Full 3.8 preserves the exact bytes of all six reviewed dependencies. The earlier GitHub export of Full 3.7 used different line endings for five ST20 files. For scripts pinned to the development hashes, use the original retained 3.7 tree or a tested 3.8 migration. Keep the hash checks enabled.

**Frozen research copies require [Full 3.7](https://github.com/FamousMaslina/EXS-Harness/tree/2e322278176ee28b8d0a185665971883c8d74272/exsharness-full).** Compare any discovery that still depends on a 3.7 script against 3.8 with matching inputs. Record whether the script can migrate or why it remains pinned. If it cannot migrate, the original may still run on 3.7. Write and test all follow-up scripts under 3.8.

[Back to EXS-Harness](README.md)
