"""Read-only verification of the released harness folder against its manifest."""
from hashlib import sha256
import json
from pathlib import Path, PurePosixPath


def files_in(folder):
    return {p.relative_to(folder).as_posix(): p for p in folder.rglob("*")
            if p.is_file() and "__pycache__" not in p.parts and p != folder / "MANIFEST.json"}


def verify_folder(folder, *, version=None, name="EXS-Harness"):
    folder = Path(folder).resolve()
    manifest_path = folder / "MANIFEST.json"
    raw = manifest_path.read_bytes()
    manifest = json.loads(raw)
    if manifest.get("name") != name or version is not None and manifest.get("version") != version:
        raise ValueError("Manifest name/version differs from the running harness")
    recorded = manifest["files_sha256"]
    if not isinstance(recorded, dict) or not recorded:
        raise ValueError("Empty or invalid harness file manifest")
    for name in recorded:
        path = PurePosixPath(name)
        if path.is_absolute() or ".." in path.parts or "\\" in name or ":" in name or str(path) != name:
            raise ValueError(f"Invalid manifest path: {name!r}")
    actual = files_in(folder)
    missing, extra = sorted(recorded.keys() - actual.keys()), sorted(actual.keys() - recorded.keys())
    changed = [name for name in sorted(recorded.keys() & actual.keys())
               if actual[name].is_symlink() or sha256(actual[name].read_bytes()).hexdigest() != recorded[name]]
    if missing or extra or changed:
        raise ValueError(f"Harness integrity mismatch: missing={missing}, extra={extra}, changed={changed}")
    return {"name": manifest["name"], "version": manifest["version"], "files_verified": len(recorded),
            "manifest_sha256": sha256(raw).hexdigest(), "status": "passed"}
