"""Capture/playback scenarios with native control checks and labeled host data."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
from struct import pack
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from c2re.actions import action_board, queue_capture, select_playback
from c2re.firmware import load_firmware, ROOT
from c2re.imaging import ImagingFixture, SensorFrame, decode_photo


DEFAULT_PHOTO = ROOT / "PICT0001.JPG"


def prepare(fw):
    board = action_board(fw)
    # Arbitrary, explicit known byte. NOT a recovered safe camera startup byte,
    # shutter-open setting, or a physical actuator command.
    board.signals.latch.pulse(0x82)
    camera = ImagingFixture(board)
    camera.inputs.cover_closed = True
    return camera


def capture_case(fw, out, *, sensor=None, width=None, height=None):
    if sensor is not None:
        if width is None or height is None:
            raise ValueError("External sensor data requires --width and --height")
        data = sensor.read_bytes()
        frame = SensorFrame(width, height, data)
        kind = "external BE16 sample fixture, not a live exposure"
    else:
        if width is not None or height is not None:
            raise ValueError("Dimensions require --sensor; default is a labeled 64x48 test raster")
        width, height = 64, 48
        data = b"".join(pack(">H", (x * 11 + y * 17) & 1023)
                        for y in range(height) for x in range(width))
        frame = SensorFrame(width, height, data)
        kind = "synthetic 64x48 ramp; not a CCD/optics simulation"
    controls = [queue_capture(fw), queue_capture(fw, busy=True), queue_capture(fw, pending=0)]
    camera = prepare(fw)
    camera.inputs.shutter(half=True, full=False)
    camera.arm()
    camera.inputs.shutter(half=True, full=True)
    camera.capture(frame)
    recovered = camera.read_frame()
    if recovered.samples != data:
        raise RuntimeError("Capture SDRAM readback differs from supplied sensor bytes")
    name = f"capture-{fw.region}.pgm"
    (out / name).write_bytes(recovered.pgm())
    if sensor is not None and sensor.read_bytes() != data:
        raise RuntimeError("External sensor input changed")
    return {"image": fw.identity(), "input_kind": kind, "artifact": name,
            "dimensions": [width, height], "bits": 10, "sample_layout": "tightly packed BE16 rows",
            "samples_sha256": sha256(data).hexdigest(), "events": camera.events,
            "native_control_cases": controls,
            "claim": "native request queues tested independently of host frame injection; no native exposure/JPEG/save"}


def playback_case(fw, out, *, photo=None, index=1, native=False):
    path = photo or DEFAULT_PHOTO
    if path.stat().st_size > 16 * 1024 * 1024:
        raise ValueError("JPEG exceeds 16 MiB fixture input limit")
    data = path.read_bytes()
    rgb, decoder = decode_photo(data)
    controls = [select_playback(fw, index=index), select_playback(fw, selector=7),
                select_playback(fw, selector=8), select_playback(fw, selector=8, alternate=True)]
    camera = prepare(fw)
    camera.open_rgb(320, 240, rgb)
    ppm = camera.ppm()
    if ppm.split(b"\n", 3)[3] != rgb:
        raise RuntimeError("Preview SDRAM readback differs from independent host-decoded RGB")
    name = f"playback-{fw.region}.ppm"
    (out / name).write_bytes(ppm)
    # PNG is a convenient viewable export of exactly the same host RGB fixture.
    import pymupdf
    png = f"playback-{fw.region}.png"
    pymupdf.Pixmap(pymupdf.csRGB, 320, 240, rgb, False).save(str(out / png))
    if path.read_bytes() != data:
        raise RuntimeError("Photo input changed")
    metadata = None
    if native:
        from c2re.jpeg import native_metadata
        metadata = native_metadata(fw, data)
        if metadata["stock_format_byte"] != 255 and metadata["stock_type"] in (1, 2):
            if metadata["main_dimensions"] != decoder["source_dimensions"]:
                raise AssertionError("Native JPEG metadata dimensions differ from independent host decoder")
    return {"image": fw.identity(), "source": str(path.resolve()), "decoder": decoder,
            "native_metadata": metadata,
            "artifacts": [name, png], "events": camera.events,
            "native_control_cases": controls, "display_mmio_trace": camera.board.trace,
            "claim": "native selection stops before lookup; host JPEG preview plus native display-enable helper"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts", type=Path, required=True)
    parser.add_argument("--mode", choices=("capture", "playback", "both"), default="both")
    parser.add_argument("--region", choices=("global", "japan"))
    parser.add_argument("--sensor", type=Path)
    parser.add_argument("--width", type=int)
    parser.add_argument("--height", type=int)
    parser.add_argument("--photo", type=Path)
    parser.add_argument("--index", type=int, default=1)
    parser.add_argument("--native-metadata", action="store_true")
    args = parser.parse_args()
    cases = []
    for region in ((args.region,) if args.region else ("global", "japan")):
        fw = load_firmware(region)
        if args.mode in ("capture", "both"):
            cases.append({"capture": capture_case(fw, args.artifacts, sensor=args.sensor,
                                                  width=args.width, height=args.height)})
        if args.mode in ("playback", "both"):
            cases.append({"playback": playback_case(fw, args.artifacts, photo=args.photo, index=args.index,
                                                    native=args.native_metadata)})
    print(json.dumps({"cases": cases, "scope": "partial initialized camera fixtures, no whole-camera boot"}))


if __name__ == "__main__":
    main()
