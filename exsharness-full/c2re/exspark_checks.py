"""Read-only regression adapter for preserved EXSpark firmware/Core pairs.

External fixtures remain outside the harness. Each verifier runs in its own
process with the harness process-tree watchdog and fresh external outputs.
"""
from hashlib import sha256
import json
from pathlib import Path
import sys

from .firmware import ROOT

FIRMWARE_HASH = "0420b910b34e5e4fd807c2eac7ac5f73d958cca29e203fea34c3a656a6056070"
CORES = {
    "camera": ("0.2.1", "3f7cf662e6a09bd89bd4c80ac751a7ed3d717b4844ad5c2b79d4d5eff32a7bcd"),
    "current": ("0.2.2", "796618c3092f5d23f864e5d5463fcd096a4b873fd9b9dc150ee70b1a846e4a2d"),
}


def available():
    return (ROOT / "c2-exspark-loader/work-core-v0.2.2/integration/PAIR.json").is_file()


def run(args, out, report, run_process):
    loader = ROOT / "c2-exspark-loader"
    report["exspark"] = result = {"status": "running", "pairs": [],
        "scope": "native GUI/receiver/completion/repaint and bounded work; isolated NAND/ECC CPU; no full MCU or uptime",
        "preservation": []}
    def preserve(stage):
        for name in ("preserve_v141.py", "preserve_v142.py"):
            text = run_process([sys.executable, "-B", loader / name], out,
                               stage + "-" + Path(name).stem, report, timeout=60)
            result["preservation"].append({"stage": stage, "verifier": name, "result": json.loads(text)})
        release = loader / "releases/EXSPARK-CORE-V0.2.2"
        text = run_process([sys.executable, "-B", release / "tools/verify_package.py",
                            "--release", release, "--archive", loader / "releases/EXSPARK-CORE-V0.2.2.zip",
                            "--manifest-sha256", "72e02529fc9843429cf5099a4f2d9ace8c6e657919ce9f21eb9cc18d0ab216e8"],
                           out, stage + "-core022", report, timeout=60)
        result["preservation"].append({"stage": stage, "verifier": "Core V0.2.2 standalone", "result": json.loads(text)})
    preserve("before")
    try:
        for pair in (("camera", "current") if getattr(args, "pair", "both") == "both" else (args.pair,)):
            pair_out = out / pair
            pair_out.mkdir(exist_ok=False)
            version, core_hash = CORES[pair]
            sources = loader / ("fw-v1.4.2" if pair == "camera" else "work-core-v0.2.2")
            build = loader / ("fw-v1.4.2/build/final" if pair == "camera" else "work-core-v0.2.2/integration")
            core_build = loader / f"core-v{version}/build/final"
            firmware = loader / "fw-v1.4.2/candidates/final/candidate.bin"
            if sha256(firmware.read_bytes()).hexdigest() != FIRMWARE_HASH:
                raise ValueError("EXSpark firmware differs from the accepted pair")
            for core in (build / "CORE.BIN", core_build / "CORE.BIN"):
                if sha256(core.read_bytes()).hexdigest() != core_hash:
                    raise ValueError(f"EXSpark Core V{version} input differs: {core}")
            item = {"firmware_version": "1.4.2", "firmware_sha256": FIRMWARE_HASH,
                    "core_version": version, "core_sha256": core_hash,
                    "camera_evidence": "working with reversed horizontal GUI keys" if pair == "camera" else "retest pending",
                    "checks": {}}
            result["pairs"].append(item)
            for kind in ("input", "gui", "responsive", "repaint"):
                verifier = sources / f"verify_{kind}.py"
                output = pair_out / f"{kind}.json"
                argv = [sys.executable, "-B", Path(__file__).with_name("exspark_case.py"),
                        "--kind", kind, "--sources", sources, "--build", build,
                        "--core-build", core_build, "--firmware", firmware, "--out", output]
                before = sha256(verifier.read_bytes()).hexdigest()
                run_process(argv, out, f"{pair}-{kind}", report, timeout=90)
                if sha256(verifier.read_bytes()).hexdigest() != before:
                    raise ValueError("EXSpark verifier changed during execution")
                check = json.loads(output.read_text())
                if check.get("status") != "passed":
                    raise AssertionError(f"{pair} {kind} verifier did not report success")
                item["checks"][kind] = {"status": "passed", "report": output.relative_to(out).as_posix(),
                                         "source": str(verifier), "source_sha256": before,
                                         "report_sha256": sha256(output.read_bytes()).hexdigest()}
        result["status"] = "passed"
    finally:
        preserve("after")
