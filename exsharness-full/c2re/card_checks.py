"""Browse custom SmartMedia images and preview their JPEGs through native reads."""
import argparse
from dataclasses import asdict
from hashlib import sha256
import json
from pathlib import Path
from struct import pack_into
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from c2re.fat import FatVolume
from c2re.firmware import load_firmware
from c2re.hardware import source_identities
from c2re.smartmedia import CardImage, NativeCard
from c2re.camera_checks import DEFAULT_PHOTO, prepare
from c2re.imaging import decode_photo


def identifier(value):
    try:
        result = bytes.fromhex(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("NAND ID must be four hex digits, e.g. ec73") from exc
    if len(result) != 2:
        raise argparse.ArgumentTypeError("NAND ID must contain two bytes")
    return result


def demo_disk(jpeg, *, bits=12, mbr=False):
    """Independent fragmented FAT fixture with two DCIM photos in separate dirs.

    Kept in the harness for deterministic suite checks. User commands never
    replace supplied images with this fixture or write it back to the input.
    """
    total, spf = (2048, 8) if bits == 12 else (6000, 24)
    start = 17 if mbr else 0
    disk = bytearray((total + start) * 512)
    if mbr:
        disk[446 + 4] = 1 if bits == 12 else 6
        pack_into("<II", disk, 446 + 8, start, total)
        disk[510:512] = b"\x55\xaa"
    base = start * 512
    disk[base:base + 3] = b"\xeb\x3c\x90"
    disk[base + 3:base + 11] = b"EXSDEMO "
    pack_into("<HBHBHHBHHHII", disk, base + 11, 512, 1, 1, 2, 32, total, 0xF8, spf, 16, 2, start, 0)
    disk[base + 510:base + 512] = b"\x55\xaa"
    fats = bytearray(spf * 512)

    def link(cluster, value):
        if bits == 16:
            pack_into("<H", fats, cluster * 2, value)
        else:
            offset = cluster + cluster // 2
            old = int.from_bytes(fats[offset:offset + 2], "little")
            pack_into("<H", fats, offset, (old & 15) | (value << 4) if cluster & 1 else (old & 0xF000) | value)

    end = 0xFFF if bits == 12 else 0xFFFF
    link(0, end - 7)
    link(1, end)
    for cluster in (2, 3, 4):
        link(cluster, end)
    root = start + 1 + 2 * spf
    data_start = root + 2

    def row(offset, name, cluster, size, attributes=0x20):
        disk[offset:offset + 11] = name
        disk[offset + 11] = attributes
        pack_into("<H", disk, offset + 26, cluster)
        pack_into("<I", disk, offset + 28, size)

    row(root * 512, b"DCIM       ", 2, 0, 0x10)
    row(data_start * 512, b"100OLYMP   ", 3, 0, 0x10)
    row(data_start * 512 + 32, b"101OLYMP   ", 4, 0, 0x10)
    count = (len(jpeg) + 511) // 512
    first_chain = list(range(5, 5 + count * 2, 2))
    second_chain = list(range(6, 6 + count * 2, 2))
    if not first_chain or max(second_chain) >= total - data_start + start + 2:
        raise ValueError("Demo photo exceeds fixture capacity")
    for number, chain in enumerate((first_chain, second_chain)):
        row((data_start + number + 1) * 512, b"P7090003JPG" if number == 0 else b"P7100009JPG",
            chain[0], len(jpeg))
        for i, cluster in enumerate(chain):
            link(cluster, chain[i + 1] if i + 1 < len(chain) else end)
            offset = (data_start + cluster - 2) * 512
            disk[offset:offset + 512] = jpeg[i * 512:(i + 1) * 512].ljust(512, b"\x00")
    for copy in range(2):
        offset = (start + 1 + copy * spf) * 512
        disk[offset:offset + len(fats)] = fats
    return bytes(disk)


def check_card(fw, image, out, *, file=None, index=1, preview=False, native=False):
    trace_path = out / f"card-{fw.region}.mmio.jsonl"
    card = NativeCard(fw, image, trace_path=trace_path)
    result = {"image": fw.identity(), "card": image.identity(), "status": "running"}
    try:
        volume = FatVolume(card.read_sector, image.input_sectors)
        files = volume.list_files()
        photos = [entry for entry in files if entry.path.upper().endswith((".JPG", ".JPEG"))]
        result.update(files=[asdict(entry) for entry in files], photo_paths=[entry.path for entry in photos],
                      filesystem=volume.identity())
        if preview or file is not None:
            if file is not None:
                path = "/" + file.replace("\\", "/").strip("/")
                matches = [entry for entry in photos if entry.path.upper() == path.upper()]
                if len(matches) != 1:
                    raise ValueError("Selected JPEG path does not exist or is ambiguous")
                selected = matches[0]
            else:
                if not 1 <= index <= len(photos):
                    raise ValueError(f"JPEG index {index} outside 1..{len(photos)}")
                selected = photos[index - 1]
            data = volume.read_file(selected)
            # Compare the complete host FAT oracle against independently sliced
            # image sectors too; the NativeCard callback separately checks each
            # actual transaction and all bytes before they enter the filesystem.
            oracle = FatVolume(image.expected, image.input_sectors)
            reference = next(entry for entry in oracle.list_files() if entry.path == selected.path)
            if data != oracle.read_file(reference):
                raise AssertionError("Native card file differs from independent image-sector oracle")
            rgb, decoder = decode_photo(data)
            metadata = None
            if native:
                from c2re.jpeg import native_metadata
                metadata = native_metadata(fw, data)
                if metadata["stock_format_byte"] != 255 and metadata["stock_type"] in (1, 2):
                    if metadata["main_dimensions"] != decoder["source_dimensions"]:
                        raise AssertionError("Native JPEG metadata differs from independent decoder dimensions")
            camera = prepare(fw)
            camera.open_rgb(320, 240, rgb)
            ppm = camera.ppm()
            if ppm.split(b"\n", 3)[3] != rgb:
                raise AssertionError("Card preview SDRAM readback differs")
            stem = f"card-playback-{fw.region}"
            (out / (stem + ".jpg")).write_bytes(data)
            (out / (stem + ".ppm")).write_bytes(ppm)
            import pymupdf
            pymupdf.Pixmap(pymupdf.csRGB, 320, 240, rgb, False).save(str(out / (stem + ".png")))
            result["playback"] = {"selected": asdict(selected), "file_sha256": sha256(data).hexdigest(),
                                  "decoder": decoder, "artifacts": [stem + extension for extension in (".jpg", ".ppm", ".png")],
                                  "native_metadata": metadata,
                                  "display_trace": camera.board.trace,
                                  "claim": "JPEG read via native NAND/ECC; host FAT and JPEG decode; native display enable"}
        result["status"] = "passed"
        return result
    except Exception as exc:
        result.update(status="failed", error=f"{type(exc).__name__}: {exc}")
        raise
    finally:
        card.close()
        result["native_reads"] = card.reads
        result["board"] = card.summary()
        result["scope"] = "initialized card fixture; host map/FAT; native ID/geometry/dispatcher/ECC/NAND; no reset boot"
        result["mmio_trace"] = {"file": trace_path.name, "sha256": card.trace_digest.hexdigest(),
                                "events": card.trace_events}
        (out / f"card-{fw.region}.json").write_text(json.dumps(result, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts", required=True, type=Path)
    parser.add_argument("--region", choices=("global", "japan"))
    parser.add_argument("--card", type=Path)
    parser.add_argument("--card-format", choices=("logical", "raw"), default="logical")
    parser.add_argument("--nand-id", type=identifier)
    parser.add_argument("--file")
    parser.add_argument("--index", type=int, default=1)
    parser.add_argument("--preview", action="store_true")
    parser.add_argument("--native-metadata", action="store_true")
    args = parser.parse_args()
    if args.native_metadata and not (args.preview or args.file):
        raise ValueError("--native-metadata requires playback or --file")
    source_identities()
    if args.card and args.card.stat().st_size > 262144 * (528 if args.card_format == "raw" else 512):
        raise ValueError("Card input exceeds 128 MiB array geometry")
    data = args.card.read_bytes() if args.card else demo_disk(DEFAULT_PHOTO.read_bytes(), bits=16)
    image = CardImage(data, format=args.card_format, identifier=args.nand_id)
    cases = [check_card(load_firmware(region), image, args.artifacts, file=args.file,
                        index=args.index, preview=args.preview, native=args.native_metadata)
             for region in ((args.region,) if args.region else ("global", "japan"))]
    if args.card and args.card.read_bytes() != data:
        raise RuntimeError("Card input changed during execution")
    print(json.dumps({"status": "passed", "source": str(args.card.resolve()) if args.card
                      else f"synthetic demo FAT image using {DEFAULT_PHOTO.name}",
                      "cases": cases}))


if __name__ == "__main__":
    main()
