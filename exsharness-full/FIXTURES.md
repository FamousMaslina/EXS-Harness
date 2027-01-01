# Offline controls and fixture guide

[Konica Minolta DiMAGE Z2](Z2.md) adds an ARM little-endian profile with checked application inputs and bounded routines.

Run these optional tests from the project root with assertions enabled. Supply the original [camera packages](CAMERAS.md) first. F810 checks use `fw/f810/SU525.bin`. Keep output files outside both editions and run each script directly so its process watchdog applies.

~~~powershell
python -B exsharness-full/checks/test_C1.py -v
if ($LASTEXITCODE) { throw 'C-2 gain checks failed' }
python -B exsharness-full/checks/test_F1.py -v
if ($LASTEXITCODE) { throw 'F810 control checks failed' }
~~~

## Windows and guard diagnostics

Both launchers resolve the CLI source before deriving keys. Separate volumes retain absolute names. UNC objdump work stages a checked copy in the local temporary directory and retains the original bytes with the report. Use a local TEMP. The process tests give startup its own 10 s budget, preserving 0.1 and 0.6 s execution limits. Contract discovery allows 60 s locally or 180 s on a UNC root or harness. Native probes retain their own watchdog.

JSON workarounds entries describe the actual run strategy. They do not prove a backend defect fired. The original direct reproductions are retained locally and run separately. Treat an unexpected fault as fatal. Discard stopped or corrupted machines. No upstream backend changes were made.

- Use NativeBlocks.run(expected_sp=...) when a segment ends in a known frame. For split calls, use check_stack on the final return. Arbitrary intermediate frames cannot reliably infer the caller SP. Stack equality alone cannot verify all windows. The known deep caller still requires isolation.
- Native uncounted SPARC execution rejects instruction hooks. Counted custom and run paths stop before unsafe JMPL execution. Explicit split_jmpl preserves the checked delay instruction. Low-level probes deliberately still expose raw behavior. A post-fault PC of one does not identify a particular transfer. Late execution hooks require a translated-block flush. A failed flush prevents reuse. Foreign Unicorn instances have no such guarantee.
- The SPARClite divscc instruction is unsupported. An invalid instruction is identified by its word in the experiment's immutable mapping. Existing bounded arithmetic helpers report their own substitutions. Do not apply those contracts to arbitrary signed inputs.
- For MIPS retain direct translation and instruction-level data checks. The virtual selector forbids non-NOP delay slots. Preflight known stores with guard_delay_store when building a separate worker. Foreign hooks cannot be inferred. Check explicit hook hits and PC with guard_stop. The raw until PC is unreliable. Verify bounded jr ra / nop return bytes with guard_return before sparse execution. Require restored SP at a declared function return.

## Paired Olympus C-2 checks

Use load_firmware("global") or load_firmware("japan"). C1 covers synthetic anchors and command serialization in c2_gain. The optional high-ISO override is a host command. C2 covers c2_sdk.Replay and the Global c2_screen.screen with a separately executed number formatter and synthetic display. C3 covers c2_cis.check with a saved, synthetic CIS row and two transfer geometries. C4 covers c2_sdk.study with host media and USB callbacks. Marker parsing, session suppression and media presence are independent. None of these fixtures models the physical camera's MCU, power timing or analog gain.

## FinePix F810 checks

The original controls set remains at 13. F1 covers f810_extra.automation, payload and identity. The optional 32-byte RAM checksum fixture admits a single checked task-delay substitution. F7 checks four sensitivity transitions. These use the SU-525 image and no transport.

## Full-only checks

- T1 and T2 use the separate S0031000 and E0031030 profile and archived reference data. Place `S0031000.bin` and `E0031030.bin` in `fw/c720uz/1030/`. The T1 and T2 acceptance tests also need external reference reports that are unavailable in this distribution. The 1.036 service selection is unchanged. The native exposure and encoding fragments use host scheduling, injected counts and a bounded table sink. They cannot establish DCT, actual file length or card commit.
- T3 through T6 exercise synthetic reference counts, crop arithmetic, display ownership, metric publication, cancellation and both preview stops. Only selected sender, worker and coordinator fragments and the result translator run natively. Display rendering, score delivery, worker readiness and button ordering are controlled by the host. A failed wait can still change a software position. Keep AF, PRESET, optical accuracy and physical readiness distinct.
- F2 through F6 cover the xD state machine, negative confirmation, read-only synthetic EVR, paired identities, service display and Drive/F controls. Their sparse workers require isolated processes. The outer deadline, CPU frame checks and mapped spans do not provide full instruction auditing. Only RAM copies below 0x7d0000 are eligible for simulated programming. No updater is exported. F7_capture individually checks effective addresses and high-register sites. The DMA descriptor extends beyond the declared RAM aperture. Keep it opaque.
- N1 checks Nikon CompactFlash and the native software update notice. stuck_busy=True injects a host refusal after 32 busy observations. N2 runs independent relocation, command writes and argument fragments. The intentional absence of NOR status, erase geometry and program replies prevents claims of a complete updater.

[Validation, external inputs and limits](../VALIDATION.md) · [Joint release notes](../CHANGELOG.md)

## Additional checks in this release

Extended Windows drive and UNC paths share output protection. The disassembler rechecks both copies after decoding. A late readiness observation fails the startup budget. See [Z2 commands](Z2.md) for the new ARM controls.

## Additional Full controls


Run each with the workspace interpreter and -B from the workspace root.
The original pinned 1.030 backup and archived traces must be present.

- checks/test_T6_route.py and test_T8.py exercise c720_timing.route and
  Timing. Guest preview gating and queue buffers are native. Host replies
  and ticks are synthetic. Repeated exchanges overwrite the previous pair.
- checks/test_T8b.py supplies the B3 label bitmaps and simulated interruptions
  to c720_label.Label. A changed word blocks replacement. Identical pixels
  remain indistinguishable.
- checks/test_T9.py covers Exposure.serial and meter. Sv 947 and 1194 select
  codes 91 and 290 on the recorded driver path. Bv 1500 avoids the Tv floor.
  These numbers do not establish physical sensitivity or headroom.
- checks/test_F2_audit.py uses f810_xd.Machine and Flow with audit=True.
  Discard faulted machines. No memory write hooks or virtual translation.
  Keep large xD jobs isolated. The audit checks declared page spans, code
  extents and command widths. It cannot infer individual RAM ownership.

## Patch checks

Both launchers check output paths against both editions under the installation
and input workspace. See [Z2 controls](Z2.md) for ARM and media coverage.

F8 and F9 exercise SU-525 RAW setup and recognition with a simulated file.
T10 through T12 cover low gain, B7 event handling, preview and settings.
Supply the exact revised B7 USER file at `fw/c720uz/b7/E0031030.bin`
alongside the original 1.030 inputs. Three metadata tests remain expected
failures pending initialization of the stock exposure converters.
