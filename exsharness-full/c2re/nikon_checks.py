"""Read-only CompactFlash checks for E2500 and E4500."""
from argparse import ArgumentParser
from dataclasses import asdict
from hashlib import sha256
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from c2re.compactflash import DRIVERS, NikonBoard
from c2re.fat import FatVolume
from c2re.firmware import load_firmware
from c2re.imaging import decode_photo


def check(fw, mode, disk, out, *, row=0, index=1, file=None, external_watchdog=False):
    board = NikonBoard(fw, disk, external_watchdog=external_watchdog)
    d = board.driver
    result = {
        "image": fw.identity(), "disk_sha256": sha256(disk).hexdigest(),
        "external_watchdog": external_watchdog, "sectors": board.device.sectors, "driver": {k: hex(v) for k, v in asdict(d).items()},
        "scope": "Native CF commands, status polling and returns. Synthetic IDENTIFY, busy interval and host DMA. "
                 "No-op timing and ASI cache helpers. No power-on, hardware timing or media writes.",
        "features": board.control("features"), "masked_register": board.control("mask"),
        "identify": board.request(), "identify_error": board.request(error=True),
        "read": board.request(row, min(2, board.device.sectors-row)),
    }
    (out / "sectors.bin").write_bytes(board.read_sector(row))
    if mode != "board":
        volume = FatVolume(board.read_sector, board.device.sectors)
        files = volume.list_files()
        result.update(files=[asdict(item) for item in files], filesystem=volume.identity())
        if mode == "playback" or file:
            photos = [x for x in files if x.path.upper().endswith((".JPG", ".JPEG"))]
            if file:
                name = "/" + file.replace("\\", "/").strip("/")
                photos = [x for x in photos if x.path.upper() == name.upper()]
                if len(photos) != 1:
                    raise ValueError("Missing or ambiguous JPEG")
                index = 1
            if not 1 <= index <= len(photos):
                raise ValueError("No matching JPEG")
            photo = photos[index-1]
            data = volume.read_file(photo)
            rgb, decoder = decode_photo(data, pixel_limit=5_000_000)
            import pymupdf
            pymupdf.Pixmap(pymupdf.csRGB, 320, 240, rgb, False).save(str(out / "preview.png"))
            (out / "selected.jpg").write_bytes(data)
            result["preview"] = {"file": asdict(photo), "decoder": decoder,
                                 "artifacts": ["selected.jpg", "preview.png"],
                                 "scope": "Host FAT12/16 and JPEG decode over verified native sector requests"}
    result.update(sectors_read=board.reads, transactions=board.transfers, status="passed")
    return result


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--region", choices=DRIVERS, required=True)
    parser.add_argument("--mode", choices=["board", "card", "playback"], required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--card", type=Path)
    parser.add_argument("--row", type=int, default=0)
    parser.add_argument("--index", type=int, default=1)
    parser.add_argument("--file")
    parser.add_argument("--external-watchdog", action="store_true", help="Requires an enclosing process watchdog")
    args = parser.parse_args()
    fw = load_firmware(args.region)
    if args.card:
        if not args.card.is_file() or not 0 < args.card.stat().st_size <= 512 << 20:
            raise ValueError("Use a regular logical CF image of at most 512 MiB")
        disk = args.card.read_bytes()
    elif args.mode == "board":
        disk = bytes((i*37 + i//512) & 255 for i in range(512*16))
    else:
        raise ValueError("Supply --card with a 512-byte-sector FAT12/16 disk image")
    result = check(fw, args.mode, disk, args.out, row=args.row, index=args.index, file=args.file,
                   external_watchdog=args.external_watchdog)
    result["source"] = str(args.card) if args.card else "16 synthetic sectors"
    if args.card and sha256(args.card.read_bytes()).hexdigest() != result["disk_sha256"]:
        raise RuntimeError("CompactFlash disk changed during execution")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
