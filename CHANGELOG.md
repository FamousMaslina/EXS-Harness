# EXS-Harness update log

[README](README.md) · [Camera changes](#camera-changes) · [CPU safeguards](#cpu-safeguards) · [Validation](#validation) · [Compatibility](#research-compatibility)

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
