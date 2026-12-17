"""Checked 32-bit images, exact stock identities and opt-in custom input."""
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
import os
import re

ROOT = Path(os.environ.get("EXS_WORKSPACE", Path(__file__).resolve().parents[2])).resolve()
HEADER_SIZE = 0x60
LOAD_BASE = 0x10000
# Preserve the legacy Olympus-only iteration contract.
VERSIONS = {"japan": "v973-75", "global": "v973u-75"}
HEADER = re.compile(rb"LENGTH=(\d+) +([A-Z0-9]+) +VER=([^ ]+) +DVR=(\d+(?:\.\d+)?) +SUM=(\d+)\r\n *")
COOLPIX = ("e2500", "e4500")
MAX_IMAGE = 128 * 1024 * 1024


@dataclass(frozen=True)
class Profile:
    camera: str
    model: str
    version: str
    revision: str
    filename: str
    digest: str


PROFILES = {
    "global": Profile("Olympus C-2 / D-230 Global", "SR973", VERSIONS["global"], "75",
                      "fw/OLYMPUS_C-2/C-2/Firmware v973u-75/Firmware.bin",
                      "9f31654d28d79da8b926181a54b1be99b00bca594530e12d8e2a42364bc5bed8"),
    "japan": Profile("Olympus C-2 Japan", "SR973", VERSIONS["japan"], "75",
                     "fw/OLYMPUS_C-2/C-2/Firmware v973-75/Firmware.bin",
                     "cbd87f969cdf70ce70698ca91bca5bb325648af31512463e7bf5f1d349c78394"),
    "e2500": Profile("Nikon COOLPIX 2500", "SX585", "v585-76", "1.10",
                     "coolpix_4500_research/Coolpix 2500/CP2500fw11/firmware.bin",
                     "39c5f61280646bcbc849d4cf95367fc6106634ee6b0446f933b04a75b2a9922a"),
    "e4500": Profile("Nikon COOLPIX 4500", "SX584", "v584-79", "1.30",
                     "coolpix_4500_research/CP4500fw13/firmware/firmware.bin",
                     "5313fba55cd75993773c1f053b3780b014ea3334c1bb2ce809617e1b658a3a12"),
}
PACKAGE_HASHES = {key: p.digest for key, p in PROFILES.items()}


def _parse(image, path):
    match = HEADER.fullmatch(image[:HEADER_SIZE])
    if match is None:
        raise ValueError(f"Unrecognized update header: {path}")
    length, model, version, revision, checksum = match.groups()
    payload = image[HEADER_SIZE:]
    if not payload or len(payload) != int(length) or sum(payload) != int(checksum):
        raise ValueError(f"Payload length/checksum mismatch: {path}")
    if model == b"SR973" and not revision.isdigit():
        raise ValueError("Olympus requires an integer DVR")
    dvr = int(revision) if revision.isdigit() else revision.decode("ascii")
    return image, payload, model.decode(), version.decode(), dvr, int(checksum)


def read_update(path):
    return _parse(path.read_bytes(), path)


@dataclass(frozen=True)
class Firmware:
    region: str
    path: Path
    package: bytes
    payload: bytes
    base: int = LOAD_BASE
    image_format: str = "update"

    def offset(self, va, size=1, *, package=False):
        offset = va - self.base
        if size <= 0 or offset < 0 or offset + size > len(self.payload):
            raise ValueError(f"Range {va:#x}+{size:#x} is outside the update payload")
        return offset + (len(self.package) - len(self.payload) if package else 0)

    def read(self, va, size):
        offset = self.offset(va, size)
        return self.payload[offset:offset + size]

    def identity(self):
        profile = PROFILES.get(self.region)
        info = {"region": self.region, "version": profile.version if profile else None,
                "path": str(self.path.relative_to(ROOT) if self.path.is_relative_to(ROOT) else self.path),
                "package_sha256": sha256(self.package).hexdigest(),
                "payload_sha256": sha256(self.payload).hexdigest(),
                "package_bytes": len(self.package), "header_bytes": len(self.package) - len(self.payload),
                "load_base": hex(self.base), "payload_bytes": len(self.payload),
                "end_exclusive": hex(self.base + len(self.payload))}
        if self.region in COOLPIX:
            info.update(camera=profile.camera, model=profile.model, revision=profile.revision)
        if self.region == "custom":
            info.update(format=self.image_format, pinned=False, camera="Custom SPARC32 BE")
        return info


def stock_path(region):
    if region not in PROFILES:
        raise ValueError(f"Unknown stock region: {region!r}")
    if region in COOLPIX:
        supplied = ROOT / "fw" / region / "firmware.bin"
        if supplied.exists() or not (ROOT / PROFILES[region].filename).exists():
            return supplied
    return ROOT / PROFILES[region].filename


def load_firmware(region):
    path = stock_path(region)
    profile = PROFILES[region]
    image, payload, model, version, revision, _ = read_update(path)
    if (sha256(image).hexdigest() != profile.digest or model != profile.model
            or version != profile.version or str(revision) != profile.revision):
        raise ValueError(f"Stock identity mismatch for {region}: {path}")
    return Firmware(region, path, image, payload)


def load_custom(path, *, base=None, image_format="auto", skip=0):
    """Custom inputs never inherit any camera's routines, devices or identity."""
    path = Path(path).resolve()
    if not path.is_file() or not 4 <= path.stat().st_size <= MAX_IMAGE:
        raise ValueError("Custom firmware must be a regular file of 4 bytes to 128 MiB")
    image = path.read_bytes()
    if image_format == "auto":
        image_format = "update" if image.startswith(b"LENGTH=") else "raw"
    if image_format == "update":
        if skip:
            raise ValueError("--skip applies only to raw files")
        payload = _parse(image, path)[1]
    elif image_format == "raw" and 0 <= skip <= len(image) - 4:
        payload = image[skip:]
    else:
        raise ValueError("Invalid image format or header skip")
    if base is None:
        base = LOAD_BASE if image_format == "update" else 0
    if base < 0 or base % 4 or len(payload) < 4 or base + len(payload) > 1 << 32:
        raise ValueError("Require aligned 32-bit mapping with at least one instruction and no wrap")
    return Firmware("custom", path, image, payload, base, image_format)


def selected(args):
    if args.region == "custom":
        if not args.firmware:
            raise ValueError("Custom camera requires --firmware PATH")
        return load_custom(args.firmware, base=args.base, image_format=args.format, skip=args.skip)
    if args.firmware or args.base is not None or args.format != "auto" or args.skip:
        raise ValueError("Use --camera custom for an external firmware or mapping override")
    return load_firmware(args.region)
