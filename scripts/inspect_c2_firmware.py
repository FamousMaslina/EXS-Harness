"""Inventory and compare the untouched Olympus update archives and payloads."""

import argparse
from collections import Counter
from hashlib import sha256
from pathlib import Path
import re
from zipfile import ZipFile


ROOT = Path(__file__).resolve().parents[1]
HEADER_SIZE = 0x60
LOAD_BASE = 0x10000
VERSIONS = {"japan": "v973-75", "global": "v973u-75"}
HEADER = re.compile(
    rb"LENGTH=(\d+) +([A-Z0-9]+) +VER=([^ ]+) +DVR=(\d+) +SUM=(\d+)\r\n *"
)


def read_update(path):
    image = path.read_bytes()
    match = HEADER.fullmatch(image[:HEADER_SIZE])
    if match is None:
        raise ValueError(f"Unrecognized update header in {path}")
    length, model, version, revision, checksum = match.groups()
    payload = image[HEADER_SIZE:]
    if len(payload) != int(length) or sum(payload) != int(checksum):
        raise ValueError(f"Payload length or checksum mismatch in {path}")
    return image, payload, model.decode(), version.decode(), int(revision), int(checksum)


def common_windows(japan, global_):
    """Count exact 256-byte matches, sampled every 256 bytes in the Japanese payload."""
    window = 0x100
    candidates = {}
    for offset in range(0, len(japan) - window + 1, window):
        candidates.setdefault(japan[offset:offset + window], []).append(offset)
    matches = {key: [] for key, offsets in candidates.items() if len(offsets) == 1}
    for offset in range(0, len(global_) - window + 1, 4):
        if (hits := matches.get(global_[offset:offset + window])) is not None and len(hits) < 2:
            hits.append(offset)
    return Counter(
        offsets[0] - candidates[key][0] for key, offsets in matches.items() if len(offsets) == 1
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--extract-to", type=Path, help="Create headerless imports in a directory")
    args = parser.parse_args()
    if args.extract_to is not None:
        args.extract_to.mkdir(parents=True, exist_ok=True)

    firmware = ROOT / "fw"
    for path in sorted(firmware.rglob("*")):
        if path.is_file():
            data = path.read_bytes()
            print(f"{len(data):>9} {sha256(data).hexdigest()} {path.relative_to(ROOT).as_posix()}")

    payloads = {}
    for region, expected_version in VERSIONS.items():
        archive = firmware / "OLYMPUS_C-2" / "C-2" / f"Firmware {expected_version}.zip"
        path = archive.with_suffix("") / "Firmware.bin"
        image, payload, model, version, revision, checksum = read_update(path)
        with ZipFile(archive) as zip_file:
            member = zip_file.getinfo("Firmware.bin")
            if zip_file.read(member) != image:
                raise ValueError(f"ZIP member differs from {path}")
        payloads[region] = payload
        print(f"{region}: {model} {version} DVR={revision} SUM={checksum}, "
              f"payload {len(payload):,} bytes, CRC32={member.CRC:08x} (whole ZIP member), "
              f"payload SHA-256={sha256(payload).hexdigest()}")
        print(f"  Analysis addresses 0x{LOAD_BASE:08x}-0x{LOAD_BASE + len(payload) - 1:08x}")
        if args.extract_to is not None:
            target = args.extract_to / f"{region}.bin"
            if target.exists() and target.read_bytes() != payload:
                raise FileExistsError(f"Existing import has different contents: {target}")
            target.write_bytes(payload)

    japan, global_ = payloads["japan"], payloads["global"]
    equal_offsets = sum(a == b for a, b in zip(japan, global_))
    prefix = next((i for i, (a, b) in enumerate(zip(japan, global_)) if a != b), len(japan))
    print(f"Identical prefix: 0x{prefix:x} bytes; identical at same offset: "
          f"{equal_offsets:,}/{len(japan):,}")
    matches = common_windows(japan, global_)
    print(f"Unique exact 256-byte windows: {matches.total():,} ({matches.total() * 256:,} JP bytes)")
    print("Most common global-minus-JP address shifts:", ", ".join(
        f"{shift:+#x}={count:,} windows" for shift, count in matches.most_common(12)
    ))


if __name__ == "__main__":
    main()
