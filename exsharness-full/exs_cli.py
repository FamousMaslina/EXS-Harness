"""EXS-Harness Full: offline SPARC, ST20-C1 and MIPS camera firmware and hardware experiments."""
import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from uuid import uuid4

from c2re.firmware import load_firmware, ROOT, selected, COOLPIX
from c2re import targets

HARNESS = Path(__file__).resolve().parent
NAME = "EXS-Harness Full"
VERSION = (HARNESS / "VERSION").read_text(encoding="utf-8").strip()
BCC = Path(os.environ.get("EXS_BCC_BIN", ROOT / "tools/sparc-bcc-2.3.1-gcc/bin")).resolve()
GHIDRA = Path(os.environ.get("EXS_GHIDRA_HOME", ROOT / "tools/ghidra_12.2_PUBLIC_20261016/ghidra_12.2_PUBLIC")).resolve()
STOCK_CHECKS = ("bad_block_bits", "smartmedia_ecc", "smartmedia_logical_read", "nor")


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def path_identity(path):
    """Compare resolved Windows aliases without rewriting paths used for I/O."""
    drive = path.drive.lower()
    if drive.startswith("\\\\?\\unc\\"):
        return type(path)("\\\\" + str(path)[8:])
    if len(drive) == 6 and drive.startswith(("\\\\?\\", "\\\\.\\")) and drive[5] == ":":
        return type(path)(str(path)[4:])
    return path


def protected_output(out, *extra):
    """Check a resolved destination against both the installation and the input workspace."""
    target = path_identity(out)
    roots = {HARNESS, *extra}
    for base in (HARNESS.parent, ROOT):
        roots.update((base / "exsharness", base / "exsharness-full"))
    return any(target.is_relative_to(path_identity(root.resolve())) for root in roots)


def source_hashes():
    paths = [Path(__file__).resolve(), HARNESS / "VERSION", HARNESS / "ghidra/C2ReExport.java"]
    paths += [p for p in (ROOT / "scripts/re_tools.py", ROOT / "scripts/c2re/__init__.py",
                          ROOT / "scripts/inspect_c2_firmware.py") if p.is_file()]
    paths += sorted((HARNESS / "c2re").glob("*.py"))
    paths += sorted((HARNESS / "c2re").glob("*.ps1"))
    paths += sorted((ROOT / "scripts").glob("emulate_c2_*.py"))
    sources = {}
    for path in paths:
        try:
            key = os.path.relpath(path_identity(path), path_identity(ROOT))
        except ValueError:
            # A separately installed harness can live on another Windows volume.
            key = str(path_identity(path))
        sources[key] = sha256(path.read_bytes()).hexdigest()
    return sources


def run_process(argv, out, stem, report, *, timeout=120, env=None,
                ready_file=None, startup_timeout=10):
    """Capture full logs, bound wall time, terminate the owned process tree."""
    log = out / (stem + ".log")
    started = time.monotonic()
    event = {"argv": [str(a) for a in argv], "cwd": str(ROOT),
             "timeout_seconds": timeout, "log": log.name}
    if ready_file is not None:
        import math
        if not math.isfinite(startup_timeout) or startup_timeout <= 0 or ready_file.exists():
            raise ValueError("A fresh readiness marker and finite positive startup budget are required")
        event["startup_timeout_seconds"] = startup_timeout
    executable = Path(argv[0])
    if executable.is_file():
        event["executable_sha256"] = sha256(executable.read_bytes()).hexdigest()
    report.setdefault("processes", []).append(event)
    options = ({"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW}
               if os.name == "nt" else {"start_new_session": True})
    with log.open("wb") as stream:
        job = None
        if os.name == "nt":
            from c2re.winjob import Job
            job = Job()
        try:
            process = subprocess.Popen(event["argv"], cwd=ROOT, env=env,
                                       stdout=stream, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, **options)
            try:
                if job:
                    job.assign(process)
                if ready_file is not None:
                    deadline = time.monotonic() + startup_timeout
                    while True:
                        ready = ready_file.is_file()
                        observed = time.monotonic()
                        if observed >= deadline:
                            event["startup_timed_out"] = True
                            raise subprocess.TimeoutExpired(argv, startup_timeout)
                        if ready:
                            event["ready_seconds"] = round(observed - started, 3)
                            break
                        if process.poll() is not None:
                            event["exited_before_ready"] = True
                            break
                        time.sleep(min(0.01, deadline - observed))
                process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                if not event.get("startup_timed_out"):
                    event["timed_out"] = True
                if job:
                    job.terminate()
                else:
                    os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=15)
            except BaseException:
                process.kill()
                process.wait(timeout=15)
                raise
        finally:
            if job:
                job.close()
        event["returncode"] = process.returncode
        event["elapsed_seconds"] = round(time.monotonic() - started, 3)
    if event.get("startup_timed_out") or event.get("exited_before_ready"):
        raise RuntimeError(f"{stem} failed before readiness (exit={process.returncode}, "
                           f"startup timeout={event.get('startup_timed_out', False)}); {log}")
    if event.get("timed_out") or process.returncode:
        raise RuntimeError(f"{stem} failed (exit={process.returncode}, timeout={event.get('timed_out', False)}); {log}")
    return log.read_text(encoding="utf-8", errors="replace")


def java_home(override=None):
    candidates = [override, os.environ.get("JAVA_HOME"), r"C:\Program Files\Android\Android Studio\jbr"]
    for candidate in candidates:
        if candidate and (Path(candidate) / "bin/java.exe").is_file():
            return Path(candidate).resolve()
    raise FileNotFoundError("No local Java found; pass --java-home pointing to a Ghidra-compatible JDK")


def doctor(args, out, report):
    import unicorn
    report["unicorn"] = {"binding": unicorn.__version__, "core": list(unicorn.uc_version()),
                         "module": unicorn.__file__}
    report["images"] = [load_firmware(region).identity() for region in ("global", "japan")]
    objdump = BCC / "sparc-gaisler-elf-objdump.exe"
    report["objdump"] = run_process([objdump, "--version"], out, "objdump-version", report, timeout=15).splitlines()[0]
    jdk = java_home(args.java_home)
    report["java"] = run_process([jdk / "bin/java.exe", "-version"], out, "java-version", report, timeout=15).splitlines()
    report["ghidra"] = {"launcher_exists": (GHIDRA / "support/analyzeHeadless.bat").is_file(),
                        "application_properties": (GHIDRA / "Ghidra/application.properties").read_text()}
    candidates = set()
    for name in ("qemu-system-sparc.exe", "qemu-sparc.exe"):
        if found := shutil.which(name):
            candidates.add(str(Path(found).resolve()))
        candidates.update(str(p.resolve()) for p in (ROOT / "tools").rglob(name))
    report["qemu"] = {"executables": sorted(candidates), "source_exists": (ROOT / "tools/qemu-master").is_dir(),
                      "camera_machine_validated": False,
                      "note": "Source availability and a SPARC binary do not supply a C-2 board model."}
    report["probes"] = probes(out, report)
    if not report["ghidra"]["launcher_exists"]:
        raise FileNotFoundError("Ghidra launcher is missing")


def verify(_args, _out, report):
    from c2re.integrity import verify_folder
    report["integrity"] = verify_folder(HARNESS, version=VERSION, name=NAME)


def probes(out, report):
    # A UNC checkout also loads test modules and large stock fixtures over SMB.
    # Keep a finite process-tree limit independent of the CPU probe budget.
    discovery_timeout = 180 if is_unc(ROOT) or is_unc(HARNESS) else 60
    run_process([sys.executable, "-B", "-m", "unittest", "discover", "-s", HARNESS / "c2re", "-p", "test_*.py", "-v"],
                out, "contract-tests", report, timeout=discovery_timeout)
    text = run_process([sys.executable, "-B", HARNESS / "c2re/probes.py"], out, "native-probes", report, timeout=30)
    result = json.loads(text)
    if not result["contract_passed"]:
        raise RuntimeError("Native CPU behavior changed beyond the recorded compatibility contract")
    return result


def integration(args, out, report):
    text = run_process([sys.executable, "-B", HARNESS / "c2re/integration_checks.py"],
                       out, "stock-integration", report, timeout=30)
    report["integration"] = json.loads(text)
    text = run_process([sys.executable, "-B", "-c",
                        "import sys,json; sys.path.insert(0,sys.argv[1]); "
                        "from c2re.storage_context import check_storage_context; "
                        "print(json.dumps(check_storage_context()))", HARNESS],
                       out, "storage-context", report, timeout=30)
    report["storage_context"] = json.loads(text)
    report["coverage"] = {"single_cpu_storage": report["storage_context"]["single_cpu_supported"],
                          "MCU_firmware": False, "physical_uptime": False}
    if getattr(args, "require_single_cpu", False) and not report["storage_context"]["single_cpu_supported"]:
        raise RuntimeError("SPARC single-CPU storage: raw wrapper unsupported at 0x20170 "
                           "(register-window corruption). See storage_context and window_depth_controls")


def exspark(args, out, report):
    from c2re.exspark_checks import run
    run(args, out, report, run_process)


def suite(_args, out, report):
    report["images"] = [load_firmware(r).identity() for r in ("global", "japan")]
    report["probes"] = probes(out, report)
    integration(_args, out, report)
    errors = []
    for name in STOCK_CHECKS:
        try:
            run_process([sys.executable, "-B", ROOT / f"scripts/emulate_c2_{name}.py"],
                        out, name, report, timeout=120)
        except RuntimeError as exc:
            errors.append(str(exc))
    if errors:
        raise RuntimeError("; ".join(errors))
    # Stock compatibility scripts deliberately still exercise the frozen standard
    # harness. The separate board child imports THIS release's CPU/firmware code.
    board(_args, out, report)
    update(_args, out, report)
    camera(_args, out, report)
    card(_args, out, report, preview=True, native=True)
    from c2re.exspark_checks import available
    if available():
        exspark(_args, out, report)
    else:
        report["exspark"] = {"status": "unavailable", "reason": "External EXSpark fixtures absent; custom integration not validated"}


def gui(args, out, report):
    image = load_firmware(args.region).identity()
    report["image"] = image
    argv = [sys.executable, "-B", HARNESS / "c2re/gui.py", "--region", args.region, "--out", out]
    result = json.loads(run_process(argv, out, "screen", report, timeout=60))
    if result["image"] != image:
        raise RuntimeError("Renderer input changed")
    report["gui"] = result


def nikon(args, out, report):
    if (getattr(args, "native_metadata", False) or getattr(args, "nand_id", None)
            or getattr(args, "card_format", "logical") != "logical" or getattr(args, "photo", None)):
        raise ValueError("COOLPIX uses a logical CompactFlash disk. NAND, C-2 metadata and --photo do not apply")
    image = load_firmware(args.region).identity()
    report["images"] = [image]
    argv = [sys.executable, "-B", HARNESS / "c2re/nikon_checks.py", "--region", args.region,
            "--mode", args.command, "--out", out, "--external-watchdog"]
    for name in ("card", "index", "file", "row"):
        value = getattr(args, name, None)
        if value is not None:
            argv += ["--" + name, value.resolve() if isinstance(value, Path) else str(value)]
    result = json.loads(run_process(argv, out, "compactflash", report, timeout=180))
    if result["image"] != image:
        raise RuntimeError("Nikon child identity mismatch")
    report[args.command] = result


def board(args, out, report):
    from c2re.hardware import source_identities
    regions = (args.region,) if getattr(args, "region", None) else ("global", "japan")
    report["images"] = [load_firmware(region).identity() for region in regions]
    report["board_sources"] = source_identities()
    argv = [sys.executable, "-B", HARNESS / "c2re/board_checks.py", "--artifacts", out,
            "--row", str(getattr(args, "row", 0))]
    if getattr(args, "region", None):
        argv += ["--region", args.region]
    if getattr(args, "card", None):
        argv += ["--card", args.card.resolve()]
    result = run_process(argv, out, "board-checks", report, timeout=60)
    report["board"] = json.loads(result)
    if report["board_sources"] != source_identities():
        raise RuntimeError("Board evidence sources changed during this run")


def scenario(args, out, report, *, module, mode=None):
    from c2re.hardware import source_identities
    regions = (args.region,) if getattr(args, "region", None) else ("global", "japan")
    report["images"] = [load_firmware(region).identity() for region in regions]
    sources = source_identities()
    report["board_sources"] = sources
    argv = [sys.executable, "-B", HARNESS / f"c2re/{module}.py", "--artifacts", out]
    if mode:
        argv += ["--mode", mode]
    for option in ("region", "nor", "sensor", "width", "height", "photo", "index"):
        value = getattr(args, option, None)
        if value is not None:
            if isinstance(value, Path):
                value = value.resolve()
            argv += ["--" + option, str(value)]
    if getattr(args, "native_metadata", False):
        argv += ["--native-metadata"]
    result = run_process(argv, out, module, report, timeout=90)
    report[mode or "update"] = json.loads(result)
    if sources != source_identities():
        raise RuntimeError("Scenario schematic changed during this run")


def update(args, out, report):
    scenario(args, out, report, module="update_checks")


def capture(args, out, report):
    scenario(args, out, report, module="camera_checks", mode="capture")


def playback(args, out, report):
    if getattr(args, "card", None):
        if args.photo:
            raise ValueError("Choose --card or --photo for playback")
        card(args, out, report, preview=True)
    else:
        if getattr(args, "file", None) or getattr(args, "nand_id", None):
            raise ValueError("--file and --nand-id require --card")
        scenario(args, out, report, module="camera_checks", mode="playback")


def card(args, out, report, *, preview=False, native=False):
    from c2re.hardware import source_identities
    regions = (args.region,) if getattr(args, "region", None) else ("global", "japan")
    report["images"] = [load_firmware(region).identity() for region in regions]
    sources = source_identities()
    report["board_sources"] = sources
    argv = [sys.executable, "-B", HARNESS / "c2re/card_checks.py", "--artifacts", out]
    for option in ("region", "card", "card_format", "nand_id", "file", "index"):
        value = getattr(args, option, None)
        if value is not None:
            if isinstance(value, Path):
                value = value.resolve()
            argv += ["--" + option.replace("_", "-"), str(value)]
    if preview:
        argv.append("--preview")
    if native or getattr(args, "native_metadata", False):
        argv.append("--native-metadata")
    report["card"] = json.loads(run_process(argv, out, "card-checks", report, timeout=180))
    if sources != source_identities():
        raise RuntimeError("Card schematic changed during execution")


def camera(args, out, report):
    scenario(args, out, report, module="camera_checks", mode="both")


def is_unc(path):
    # Resolved Windows paths include mapped drives and extended UNC names.
    drive = path.drive.lower()
    return drive.startswith("\\\\?\\unc\\") or (
        drive.startswith("\\\\") and not drive.startswith(("\\\\?\\", "\\\\.\\")))


def decode_prefix(raw, data, start, out, stem, report):
    """Keep the original range in the report directory even on decoder failure."""
    raw.write_bytes(data)

    def decode(path):
        return run_process([BCC / "sparc-gaisler-elf-objdump.exe", "-D", "-b", "binary",
                            "-m", "sparc:sparclite", "-EB", f"--adjust-vma={start:#x}", path],
                           out, stem, report, timeout=30)

    if not is_unc(raw):
        return decode(raw)
    local = Path(tempfile.gettempdir()).resolve()
    if is_unc(local):
        raise ValueError("SPARClite objdump requires a local TEMP directory for UNC input")
    stream = tempfile.NamedTemporaryFile(dir=local, suffix=".bin", delete=False)
    staged = Path(stream.name)
    try:
        with stream:
            stream.write(data)
        if staged.read_bytes() != data or raw.read_bytes() != data:
            raise RuntimeError("Staged objdump input differs from firmware range")
        report.setdefault("staged_inputs", {})[stem] = {
            "artifact": raw.name, "sha256": sha256(data).hexdigest()}
        listing = decode(staged)
        if staged.read_bytes() != data or raw.read_bytes() != data:
            raise RuntimeError("Decoder input changed during objdump")
        return listing
    finally:
        staged.unlink()


def disasm(args, out, report):
    fw = selected(args)
    if args.start & 3 or args.size & 3 or not 0 < args.size <= 0x10000:
        raise ValueError("Instruction range must be aligned; size must be 4..0x10000 bytes")
    data = fw.read(args.start, args.size)
    report["image"] = fw.identity()
    report["range"] = {"start": hex(args.start), "end_exclusive": hex(args.start + args.size),
                       "payload_offset": hex(fw.offset(args.start, args.size)),
                       "package_offset": hex(fw.offset(args.start, args.size, package=True))}
    raw = out / "range.bin"
    assembly = decode_prefix(raw, data, args.start, out, "objdump", report)
    (out / "range.asm").write_text(assembly, encoding="utf-8")


def ghidra(args, out, report):
    fw = selected(args)
    entries = list(dict.fromkeys(args.entries))
    if not 1 <= len(entries) <= 64:
        raise ValueError("Request 1..64 function entries in one batch")
    for entry in entries:
        fw.offset(entry, 8)
        if entry & 3:
            raise ValueError(f"Unaligned function entry: {entry:#x}")
    identity = fw.identity()
    report["image"] = identity
    cache = ROOT / "tmp/exsharness-full/ghidra-cache" / (args.region + "-" + hex(fw.base) + "-" + identity["payload_sha256"][:16])
    cache.mkdir(parents=True, exist_ok=True)
    # Exclusive lock, including import and processing. Never share a project with a GUI.
    lock = cache / "runner.lock"
    with lock.open("x", encoding="utf-8") as stream:
        stream.write(str(os.getpid()))
    try:
        binary = cache / "payload.bin"
        if binary.exists() and binary.read_bytes() != fw.payload:
            raise ValueError("Cached headerless image differs; inspect cache before removing it")
        binary.write_bytes(fw.payload)
        project = cache / "project"
        project.mkdir(exist_ok=True)
        imported = not (project / "C2RE.gpr").exists()
        argv = [str(project), "C2RE"]
        if imported:
            argv += ["-import", str(binary), "-processor", "sparc:BE:32:default", "-cspec", "default",
                     "-loader", "BinaryLoader", "-loader-baseAddr", hex(fw.base)]
        else:
            argv += ["-process", "payload.bin", "-readOnly"]
        argv += ["-noanalysis", "-scriptPath", str(HARNESS / "ghidra"), "-log", str(out / "application.log"),
                 "-scriptlog", str(out / "script.log"), "-postScript", "C2ReExport.java", str(out),
                 identity["payload_sha256"], str(len(fw.payload)), hex(fw.base), *[hex(e) for e in entries]]
        home = java_home(args.java_home)
        user_cache = cache / "user"
        user_cache.mkdir(exist_ok=True)
        env = {"JAVA_HOME": str(home), "PATH": str(home / "bin") + os.pathsep + os.environ.get("PATH", ""),
               "APPDATA": str(user_cache), "USERPROFILE": str(user_cache),
               "GHIDRA_JAVA_OPTIONS": f'-Duser.home="{user_cache}" -Djava.io.tmpdir="{user_cache}"'}
        job = {"launcher": str(GHIDRA / "support/analyzeHeadless.bat"), "arguments": argv, "environment": env}
        write_json(out / "ghidra-job.json", job)
        report["ghidra"] = {"cache": str(cache), "imported": imported, "entries": [hex(e) for e in entries],
                            "application_properties": (GHIDRA / "Ghidra/application.properties").read_text(),
                            "launcher_sha256": sha256(Path(job["launcher"]).read_bytes()).hexdigest()}
        run_process(["powershell.exe", "-NoProfile", "-NonInteractive", "-File", HARNESS / "c2re/run_headless.ps1",
                     "-Job", out / "ghidra-job.json"], out, "headless", report, timeout=args.timeout)
        exported = json.loads((out / "export.json").read_text(encoding="utf-8"))
        if (not exported.get("success") or exported.get("base") != fw.base or exported.get("payload_sha256") != identity["payload_sha256"]
                or [x["entry"] for x in exported["functions"]] != [hex(e) for e in entries]
                or not all(x["success"] for x in exported["functions"])):
            raise RuntimeError("Ghidra export incomplete; inspect export.json and logs")
        for entry in entries:
            for suffix in ("asm", "c"):
                if not (out / f"{entry:08x}.{suffix}").stat().st_size:
                    raise RuntimeError("Ghidra returned an empty export")
            # Independent SPARClite decoding of the entry prefix. A function's
            # complete control flow still requires the analyst to choose ranges.
            size = min(64, (len(fw.payload) - (entry - fw.base)) & ~3)
            raw = out / f"{entry:08x}.bin"
            decode_prefix(raw, fw.read(entry, size), entry, out, f"{entry:08x}.objdump", report)
    finally:
        lock.unlink()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=f"{NAME} V{VERSION}")
    parser.add_argument("--out", type=Path, help="New artifact directory; existing paths are rejected")
    sub = parser.add_subparsers(dest="command", required=True)
    targets.add_commands(sub)
    sub.add_parser("z2-boot", help="Private Z2 readback, reset and read-only boot fragments")
    sub.add_parser("z2-media", help="Private Z2 playback, synthetic FAT16 and RAW controls")
    from c2re import c720_cli, f810_cli
    c720_cli.commands(sub, True)
    sub.add_parser("verify", help="Read-only verification of the frozen harness folder")
    integration_parser = sub.add_parser("integration", help="Native receiver/completion, palette and integration controls")
    integration_parser.add_argument("--require-single-cpu", action="store_true", help="Fail if the complete raw wrapper cannot execute on one CPU")
    exspark_parser = sub.add_parser("exspark", help="Read-only EXSpark input/GUI/bounded-work/repaint regressions and frozen old-binary control")
    exspark_parser.add_argument("--pair", choices=("camera", "current", "both"), default="both")
    check = sub.add_parser("doctor", help="Identity, installation and CPU compatibility checks")
    check.add_argument("--java-home")
    sub.add_parser("suite", help="Contracts, stock regressions, NAND, update, capture/playback and custom card fixtures")
    screen = sub.add_parser("gui", help="Render and verify a stock update notice without flashing")
    screen.add_argument("--camera", "--region", dest="region", required=True, choices=(*targets.PROFILES, 'c720uz'))
    c720_cli.update_args(screen)
    model = sub.add_parser("board", help="Run Olympus, Nikon or F810 board fixtures")
    model.add_argument("--camera", "--region", dest="region", choices=("global", "japan", "c720uz", "f810", *COOLPIX), help="Default: both Olympus regions")
    model.add_argument("--firmware", type=Path, help="F810 service package only")
    model.add_argument("--card", type=Path, help="Immutable NAND (Olympus) or logical CF (Nikon) image")
    model.add_argument("--row", type=lambda x: int(x, 0), default=0, help="NAND page or CF sector to read")
    for name in ("update", "capture", "playback", "camera", "card"):
        command = sub.add_parser(name, help={
            "update": "Native stock SUM gate and RAM updater against an in-memory NOR copy",
            "capture": "Native request queues plus host-supplied 10-bit capture fixture",
            "playback": "Preview a JPEG file or a JPEG on a custom card through native storage reads",
            "camera": "Run capture and playback fixture checks",
            "card": "Browse an immutable FAT12/16 card through native storage reads"}[name])
        choices = ("global", "japan", *COOLPIX) if name in ("card", "playback") else ("global", "japan")
        command.add_argument("--camera", "--region", dest="region", choices=(*choices, 'c720uz'), help="Default: both Olympus regions")
        if name == "update":
            c720_cli.update_args(command)
            command.add_argument("--nor", type=Path, help="Optional immutable 1 MiB C-2 or 2 MiB C-720 dump; default synthetic array")
        if name in ("capture", "camera"):
            command.add_argument("--sensor", type=Path, help="Immutable tightly packed BE16 10-bit samples")
            command.add_argument("--width", type=int)
            command.add_argument("--height", type=int)
        if name in ("playback", "camera"):
            command.add_argument("--photo", type=Path, help="JPEG; default repository sample PICT0001.JPG")
            command.add_argument("--index", type=int, default=1, help="One-based stock selection fixture index")
        if name in ("playback", "card"):
            command.add_argument("--card", type=Path, help="Immutable CF, SmartMedia logical disk or raw NAND image")
            command.add_argument("--card-format", choices=("logical", "raw"), default="logical",
                                 help="512-byte disk sectors or complete interleaved 512+16 NAND pages")
            command.add_argument("--nand-id", help="Two-byte ID fixture, e.g. ec73; default inferred capacity")
            command.add_argument("--file", help="Card JPEG short-name path, e.g. /DCIM/100OLYMP/P7090003.JPG")
        if name in ("playback", "camera", "card"):
            command.add_argument("--native-metadata", action="store_true",
                                 help="Run stock JPEG/Exif parser with explicit host file services")
    for name in ("disasm", "ghidra"):
        command = sub.add_parser(name)
        targets.image_options(command)
        if name == "disasm":
            command.add_argument("--start", type=lambda x: int(x, 0), required=True)
            command.add_argument("--size", type=lambda x: int(x, 0), required=True)
        else:
            command.add_argument("--entries", type=lambda x: int(x, 0), nargs="+", required=True)
            command.add_argument("--java-home")
            command.add_argument("--timeout", type=int, default=180)
    args = parser.parse_args(argv)
    if args.command == "board" and args.firmware is not None and args.region != "f810":
        parser.error("board --firmware requires --camera f810")
    if sys.flags.optimize:
        parser.error("Do not use -O: existing research scripts use assertions")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out = (args.out or ROOT / "tmp/exsharness-full/runs" / f"{stamp}-{args.command}-{uuid4().hex[:8]}").resolve()
    if protected_output(out):
        parser.error("Choose an output directory outside the frozen harness")
    out.mkdir(parents=True, exist_ok=False)
    report = {"schema": 1, "harness": {"name": NAME, "version": VERSION, "path": str(HARNESS), "baseline": "EXS-Harness 1.3"},
              "command": args.command, "started_utc": stamp, "status": "running",
              "python": sys.version, "executable": sys.executable, "sources": source_hashes()}
    if args.command in ("suite", "doctor"):
        import unicorn
        report["unicorn"] = {"binding": unicorn.__version__, "core": list(unicorn.uc_version()),
                             "module": unicorn.__file__}
    started = time.monotonic()
    try:
        if args.command in ("z2-media", "z2-boot"):
            from c2re import z2_cli
            z2_cli.fixture(args.command, out, report, run_process)
        elif getattr(args, "region", None) == "z2":
            from c2re import z2_cli
            z2_cli.dispatch(args, out, report, run_process)
        elif getattr(args, "region", None) == "f810":
            f810_cli.dispatch(args, out, report, run_process, HARNESS, True)
        elif getattr(args, "region", None) == "c720uz":
            c720_cli.dispatch(args, out, report, run_process, HARNESS, True)
        elif getattr(args, "slow", False) or getattr(args, "system", False):
            raise ValueError("--slow and --system require --camera c720uz")
        elif args.command in ("board", "card", "playback") and args.region in COOLPIX:
            nikon(args, out, report)
        elif args.command in ("profiles", "info", "custom", "run", "routines"):
            targets.dispatch(args, out, report, run_process, HARNESS)
        else:
            globals()[args.command](args, out, report)
        if args.command in ("suite", "doctor"):
            report["profiles"] = targets.profiles()
        if args.command == "suite":
            targets.installed_checks(out, report, run_process, HARNESS)
            f810_cli.installed(out, report, run_process, HARNESS, True)
            c720_cli.installed(out, report, run_process, HARNESS, True)
            for region, record in report["camera_routines"].items():
                if record["status"] != "passed":
                    continue
                identity = record["image"]
                gui(argparse.Namespace(region=region), out / region, record)
                if record["image"] != identity or load_firmware(region).identity() != identity:
                    raise RuntimeError("Image changed during GUI check")
                if region in COOLPIX:
                    nikon(argparse.Namespace(region=region, command="board", row=5), out / region, record)
                    if record["images"] != [identity] or load_firmware(region).identity() != identity:
                        raise RuntimeError("Input changed between routine and board checks")
        # Detect changes to pinned original inputs during the experiment too.
        for image in report.get("images", [report["image"]] if "image" in report else []):
            actual = selected(args) if image["region"] == "custom" else load_firmware(image["region"])
            if actual.identity() != image:
                raise RuntimeError("Firmware identity changed during this run")
        if report["sources"] != source_hashes():
            raise RuntimeError("Research sources changed during this run; rerun for a coherent record")
        report["status"] = "passed"
    except Exception as exc:
        report["status"] = "failed"
        report["error"] = f"{type(exc).__name__}: {exc}"
    report["elapsed_seconds"] = round(time.monotonic() - started, 3)
    write_json(out / "report.json", report)
    print(f"{report['status'].upper()}: {out / 'report.json'}")
    if "probes" in report:
        print("Offline CPU/fixture checks only. See probes.observations for mode-specific limitations.")
    if report.get("coverage", {}).get("single_cpu_storage") is False:
        print("Single-CPU raw-wrapper coverage remains unsupported; integration --require-single-cpu fails on this gap.")
    if report.get("error"):
        print(report["error"], file=sys.stderr)
    return int(report["status"] != "passed")


if __name__ == "__main__":
    raise SystemExit(main())
