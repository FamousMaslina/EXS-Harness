"""Schematic-constrained host imaging fixtures; no invented ASIC capture MMIO.

Raw samples are explicitly supplied 10-bit values, not synthesized CCD
photometry. Playback uses a named host decoder and an RGB preview fixture,
not the camera's native complementary-CFA/JPEG or analog LCD pipeline.
"""
from dataclasses import dataclass
from hashlib import sha256
from struct import iter_unpack
from .nand import DeviceError


class SystemInputs:
    # I-15 scan table, IC301/27,28,45 and /53,54. These are connector signals,
    # NOT recovered MCU messages or CPU MMIO addresses.
    MATRIX = (("right", "left", "up"), ("down", "menu", "lcd"))

    def __init__(self):
        self.keys = set()
        self.half = self.full = False
        self.cover_closed = False

    def shutter(self, *, half, full):
        if type(half) is not bool or type(full) is not bool or full and not half:
            raise DeviceError("Full press requires the explicit first-stage contact")
        self.half, self.full = half, full

    def scan(self, row):
        if row not in (0, 1) or not self.keys <= {key for line in self.MATRIX for key in line}:
            raise DeviceError("Unknown key or scan row")
        # Active-low grounded contacts and pull-ups drawn on I-15. Only one
        # driven scan row is modeled; matrix ghosting/MCU scanning is omitted.
        return tuple(0 if key in self.keys else 1 for key in self.MATRIX[row])


@dataclass(frozen=True)
class SensorFrame:
    width: int
    height: int
    samples: bytes  # Explicit tightly packed rows of big-endian uint16.

    def __post_init__(self):
        if (type(self.width) is not int or type(self.height) is not int
                or not 1 <= self.width <= 1704 or not 1 <= self.height <= 1257
                or not isinstance(self.samples, bytes)
                or len(self.samples) != self.width * self.height * 2):
            raise ValueError("Bounded dimensions and exact big-endian uint16 frame required")
        if any(value > 1023 for value, in iter_unpack(">H", self.samples)):
            raise ValueError("I-10/AD9848 path carries 10-bit samples; values above 1023 rejected")

    def pgm(self):
        # Netpbm 16-bit samples are big endian; retain all ten supplied bits.
        return f"P5\n{self.width} {self.height}\n1023\n".encode("ascii") + self.samples


class ImagingFixture:
    RAW_BASE = 0x01040000
    PREVIEW_BASE = 0x01000000
    LIMIT = 0x01700000  # Fixture reservation, not recovered allocator metadata.

    def __init__(self, board):
        self.board = board
        self.inputs = SystemInputs()
        self.state = "idle"
        self.events = []
        self.raw = None
        self.preview = None
        self.generation = board.fixture_generation

    def _ready(self):
        self.board._check_execution()
        if self.generation != self.board.fixture_generation:
            raise DeviceError("Discard imaging fixture after SDRAM reinitialization")
        if not self.inputs.cover_closed:
            raise DeviceError("Fixture cover is open")
        if self.board.signals.latch.value is None:
            raise DeviceError("An explicit known whole-byte latch fixture is required")

    def arm(self):
        self._ready()
        if self.state != "idle" or not self.inputs.half or self.inputs.full:
            raise DeviceError("Capture arm requires idle state and first-stage press")
        self.state = "armed"
        self.events.append({"event": "first_stage", "source": "host contact fixture, I-15"})

    def capture(self, frame):
        self._ready()
        if not isinstance(frame, SensorFrame):
            raise TypeError("Validated SensorFrame required")
        if self.state != "armed" or not self.inputs.full:
            raise DeviceError("Capture requires arm then second-stage press")
        if self.board.signals.bus.owner != "cpu":
            raise DeviceError("Capture fixture cannot acquire an already owned bus")
        if self.RAW_BASE + len(frame.samples) > self.LIMIT:
            raise DeviceError("Sensor fixture exceeds reserved SDRAM")
        before = self.board.signals.latch.value
        self.board.signals.bus.owner = "asic"
        try:
            # Host memory injection is explicit. No fake DMA/IRQ completion
            # register or native pixel-processing claim is introduced.
            self.board.cpu.mem_write(self.RAW_BASE, frame.samples)
            self.raw = (frame.width, frame.height, len(frame.samples))
        finally:
            self.board.signals.bus.owner = "cpu"
        self.state = "captured"
        self.events.append({"event": "frame_injected", "address": hex(self.RAW_BASE),
                            "bytes": len(frame.samples), "samples_sha256": sha256(frame.samples).hexdigest(),
                            "latch_before": before, "latch_after": self.board.signals.latch.value,
                            "source": "host supplied 10-bit samples; DMA/timing unmodeled"})

    def read_frame(self):
        self._ready()
        if self.state != "captured" or self.raw is None or self.board.signals.bus.owner != "cpu":
            raise DeviceError("No CPU-owned completed capture")
        width, height, size = self.raw
        return SensorFrame(width, height, bytes(self.board.cpu.mem_read(self.RAW_BASE, size)))

    def open_rgb(self, width, height, rgb):
        self._ready()
        if (type(width) is not int or type(height) is not int or not 1 <= width <= 640
                or not 1 <= height <= 480 or len(rgb) != width * height * 3):
            raise ValueError("Exact bounded RGB preview required")
        if self.state == "armed" or self.board.signals.bus.owner != "cpu":
            raise DeviceError("Playback cannot replace an armed capture or use an owned bus")
        self.board.cpu.mem_write(self.PREVIEW_BASE, bytes(rgb))
        # Original helper validates argument, writes known MMIO, returns natively.
        result = self.board.call(0x133D4, 1)
        if result != 0 or self.board.display_enabled is not True:
            raise DeviceError("Native display-enable helper failed")
        self.preview = (width, height)
        self.state = "playback"
        self.events.append({"event": "host_rgb_preview", "address": hex(self.PREVIEW_BASE),
                            "width": width, "height": height, "rgb_sha256": sha256(rgb).hexdigest(),
                            "display_helper": "0x133d4", "register": "0xa0042c",
                            "scope": "RGB RAM fixture; not native packed UI format or analog LCD scanout"})

    def ppm(self):
        self._ready()
        if self.state != "playback" or self.preview is None or self.board.signals.bus.owner != "cpu":
            raise DeviceError("No readable playback preview")
        width, height = self.preview
        return (f"P6\n{width} {height}\n255\n".encode("ascii")
                + bytes(self.board.cpu.mem_read(self.PREVIEW_BASE, width * height * 3)))

    def reset(self, *, asic=False):
        (self.board.asic_reset if asic else self.board.main_reset)(True)
        self.state = "idle"
        self.raw = self.preview = None
        self.events.append({"event": "asic_reset" if asic else "main_reset"})

    def release(self):
        self._ready()
        if self.state == "armed":
            raise DeviceError("Release an armed exposure by resetting the fixture")
        self.inputs.shutter(half=False, full=False)
        self.state = "idle"
        self.raw = self.preview = None
        self.events.append({"event": "release"})


def _entropy_end(data, start):
    offset = start
    while True:
        marker = data.find(b"\xff", offset)
        if marker < 0:
            break
        offset = marker + 1
        while offset < len(data) and data[offset] == 0xFF:
            offset += 1
        if offset == len(data):
            break
        code = data[offset]
        if code != 0 and not 0xD0 <= code <= 0xD7:
            if marker == start:
                raise ValueError("JPEG scan has no compressed data")
            return marker
        offset += 1
    raise ValueError("Truncated JPEG scan; missing end marker")


def _jpeg_dimensions(data):
    # Follow the outer marker stream. Exif thumbnails, stuffed entropy bytes,
    # restart markers and intermediate progressive scans cannot end the image.
    offset, dimensions = 2, None
    saw_scan = False
    while offset < len(data):
        if data[offset] != 0xFF:
            raise ValueError("Malformed JPEG marker stream")
        while offset < len(data) and data[offset] == 0xFF:
            offset += 1
        if offset >= len(data):
            break
        marker = data[offset]
        offset += 1
        if marker == 0xD9:
            if not saw_scan:
                raise ValueError("JPEG ended before its first scan")
            return dimensions
        if marker == 0x01:
            continue
        if marker in (0x00, 0xD8) or 0xD0 <= marker <= 0xD7:
            raise ValueError("Unexpected JPEG marker outside scan data")
        if offset + 2 > len(data):
            raise ValueError("Truncated JPEG segment")
        size = int.from_bytes(data[offset:offset + 2], "big")
        if size < 2 or offset + size > len(data):
            raise ValueError("Invalid JPEG segment length")
        if marker in (0xC0, 0xC1, 0xC2):
            if dimensions is not None or size < 8 or size != 8 + 3 * data[offset + 7]:
                raise ValueError("Invalid JPEG frame header")
            dimensions = (int.from_bytes(data[offset + 5:offset + 7], "big"),
                          int.from_bytes(data[offset + 3:offset + 5], "big"))
        if marker == 0xDA:
            if dimensions is None or size < 8 or size != 6 + 2 * data[offset + 2]:
                raise ValueError("Invalid JPEG scan header")
            saw_scan = True
            offset = _entropy_end(data, offset + size)
            continue
        offset += size
    raise ValueError("Truncated JPEG; missing outer end marker")


def decode_photo(data, *, width=320, height=240, pixel_limit=4_000_000):
    """Explicit host codec, kept separate from firmware and schematic facts."""
    import importlib.metadata
    import pymupdf
    if not data.startswith(b"\xff\xd8") or len(data) > 16 * 1024 * 1024:
        raise ValueError("A JPEG of at most 16 MiB is required")
    dimensions = _jpeg_dimensions(data)
    if not all(1 <= v <= 4096 for v in dimensions):
        raise ValueError("Unsupported or excessive JPEG dimensions")
    if not 1 <= pixel_limit <= 5_000_000 or dimensions[0] * dimensions[1] > pixel_limit:
        raise ValueError("JPEG exceeds host fixture pixel budget")
    if not 1 <= width <= 640 or not 1 <= height <= 480:
        raise ValueError("Preview dimensions outside fixture bounds")
    pix = pymupdf.Pixmap(data)
    if pix.width != dimensions[0] or pix.height != dimensions[1]:
        raise ValueError("JPEG decoder dimensions differ from frame header")
    pix = pymupdf.Pixmap(pymupdf.csRGB, pix)
    src = pix.samples
    rgb = bytearray(width * height * 3)
    # Deliberately simple, reproducible host nearest-neighbor preview. No claim
    # that these are the camera's scaling coefficients or pixel format.
    for y in range(height):
        for x in range(width):
            start = ((y * pix.height // height) * pix.width + x * pix.width // width) * pix.n
            dest = (y * width + x) * 3
            rgb[dest:dest + 3] = src[start:start + 3]
    return bytes(rgb), {"codec": "host PyMuPDF", "version": importlib.metadata.version("PyMuPDF"),
                        "source_dimensions": list(dimensions), "preview_dimensions": [width, height],
                        "source_sha256": sha256(data).hexdigest(),
                        "scope": "host JPEG decode/nearest-neighbor preview, no firmware pixel decode"}
