"""C-720 USB bulk-only transport. Live access requires an explicitly selected interface."""
from contextlib import contextmanager
import struct
import zlib

from .c720 import check, digest, member, HOME, SDRAM, call

VID, PID = 0x07b4, 0x0102
BASE = 0x40100000
CBW = struct.Struct("<4sIIBBB16s")
CSW = struct.Struct("<4sIIB")
HEADER = struct.Struct("<IHHI")


def evidence(images):
    block = images.rom[2][1]
    config = block[0x51364:0x51384]
    check(config == bytes.fromhex("09022000010100c0320904000002080650000705010240000007058202400000"),
          "Unexpected mass-storage descriptors")
    for off in (0x40198, 0x905c4):
        check(struct.unpack_from("<HHHH", block, off) == (VID, PID, VID, PID), "VID/PID data")
    result = dict(vid_pid="07b4:0102", configuration=config.hex(), bulk_out=1, bulk_in=130,
                  packet_size=64, interface="08/06/50", device_template=block[0x51350:0x51362].hex())
    path = HOME / "Adj Software/Setup v1.0rev2.zip"
    if path.exists():
        setup = member(path, "Setup v1.0rev2.EXE", 2076501,
                       "2fa81a4632f1ba8e0b44ab54431bb26f83104988e9f6db656a31be56cb533fda")
        # Wise raw DEFLATE streams. Never execute, install, or load the vendor utility.
        inf, dll, app = (zlib.decompress(setup[i:], -15) for i in (0x18c4b0, 0x191704, 0x151a7a))
        check(b"VID_07B4&PID_0102" in inf and b"Usb42Reg.DLL" in app and b"OpenSession" in app
              and b"GetDeviceInfo" in dll and b"SendASPI32Command" in dll, "Setup evidence changed")
        result["adjustment"] = dict(utility=digest(app), driver_inf=digest(inf), usb42reg=digest(dll))
    return result


class M66291:
    """16-bit U1200 fixture for the stock endpoint setup and D0 FIFO helpers."""
    def __init__(self):
        self.reg = {i: 0 for i in (4, 0x28, 0x2a, 0x2c, 0x30, 0x32, 0x40, 0x42,
                                   0x60, 0x62, 0x64, 0x66)}
        self.rx, self.tx = bytearray(), bytearray()
        self.trace = []

    def handles(self, address):
        return BASE <= address < BASE + 128

    def transfer(self, pc, address, width, value):
        off = address - BASE
        check(width == 2 and (off in self.reg or off == 0x44), "Unsupported USB register")
        reading = value is None
        if off == 0x44:
            if reading:
                check(self.rx, "FIFO underflow")
                value = int.from_bytes(self.rx[:2], "little")
                del self.rx[:2]
            else:
                check(len(self.tx) < 512, "FIFO overflow")
                self.tx.extend(value.to_bytes(2, "little")[:1 if self.reg[0x40] & 0xc0 == 0x40 else 2])
        elif reading:
            value = self.reg[off]
        else:
            self.reg[off] = value
        self.trace.append([hex(pc), "read" if reading else "write", hex(address), value])
        return value


def fifo_test(images):
    chip = M66291()
    bus = images.bus(chip)
    call(bus, 0x4007dc30, [SDRAM])
    check([chip.reg[i] for i in (0x28, 0x30, 0x60, 0x64, 4)] ==
          [0x8084, 0x8401, 0x47c8, 0x67d8, 6], "Endpoint setup mismatch")
    init = list(chip.trace)
    sizes = [1, 2, 13, 31, 63, 64, 65, 511, 512]
    buf = SDRAM+0x10000
    for length in sizes:
        data = bytes((i*73+11) & 255 for i in range(length))
        chip.rx[:] = data
        bus.put(buf-1, b"\xa5"*(length+3))
        call(bus, 0x4007ddd8, [SDRAM, buf, length])
        check(not chip.rx and bus.read(buf-1, length+3) == b"\xa5"+data+b"\xa5\xa5", "USB RX")
        chip.tx.clear()
        call(bus, 0x4007dd5c, [SDRAM, buf, length])
        check(chip.tx == data, "USB TX")
    return dict(setup=init, transfers=len(chip.trace), lengths=sizes,
                fixture="Host FIFO and register latches, no bus timing or interrupts")


def request(tag, cdb, length, incoming):
    check(1 <= len(cdb) <= 16 and 0 < tag <= 0xffffffff and 0 < length <= 65536, "CBW bounds")
    return CBW.pack(b"USBC", tag, length, 128 if incoming else 0, 0, len(cdb), cdb)


def validate_status(raw, tag, residue):
    check(len(raw) == 13 and CSW.unpack(raw) == (b"USBS", tag, residue, 0), "Invalid or failed CSW")


def vendor(code, length):
    check(code in (0xc0, 0xc2, 0xc3) and 12 <= length <= 65536, "Unsupported service phase")
    return struct.pack(">B5xI2x", code, length)


def container(raw, kind, code, transaction):
    check(len(raw) >= 12, "Short service response")
    size, k, op, tx = HEADER.unpack_from(raw)
    check(12 <= size <= len(raw) and (k, op, tx) == (kind, code, transaction), "Service header")
    return raw[12:size]


def device_info(raw):
    """Parse the standard DeviceInfo fields, omitting the serial number."""
    pos = 0
    def take(n):
        nonlocal pos
        check(pos+n <= len(raw), "Short DeviceInfo field")
        pos += n
        return raw[pos-n:pos]
    def integer(n):
        return int.from_bytes(take(n), "little")
    def string():
        data = take(integer(1)*2)
        check(not data or data.endswith(b"\0\0"), "Unterminated DeviceInfo string")
        return data[:-2].decode("utf-16le")
    version, extension, revision = integer(2), integer(4), integer(2)
    description, mode = string(), integer(2)
    arrays = []
    for _ in range(5):
        count = integer(4)
        check(count <= 4096, "Excessive DeviceInfo count")
        arrays.append([hex(integer(2)) for _ in range(count)])
    maker, model, firmware = string(), string(), string()
    string()
    return dict(standard=version, extension=extension, revision=revision, description=description,
                mode=mode, operations=arrays[0], properties=arrays[2], manufacturer=maker,
                model=model, firmware=firmware)


def probe(exchange, service):
    inquiry = exchange(1, bytes.fromhex("120000002400"), 36, None)
    check(len(inquiry) == 36 and inquiry[8:16].strip() == b"OLYMPUS", "Unexpected INQUIRY")
    product = inquiry[16:32].strip().decode("ascii")
    result = dict(product=product, revision=inquiry[32:].decode("ascii"))
    if service:
        check(product in ("C720UZ", "C-720UZ"), "Shared PID, model not confirmed by INQUIRY")
        # Only GetDeviceInfo. No calibration, captures, property changes or arbitrary CDBs.
        exchange(2, vendor(0xc0, 12), 12, HEADER.pack(12, 1, 0x1001, 1))
        data = exchange(3, vendor(0xc2, 4096), 4096, None)
        response = exchange(4, vendor(0xc3, 12), 12, None)
        check(not container(response, 3, 0x2001, 1), "Unexpected response parameters")
        result["info"] = device_info(container(data, 2, 0x1001, 1))
    return result


def exchange_for(device, log):
    def exchange(tag, cdb, size, data):
        cbw = request(tag, cdb, size, data is None)
        check(device.write(1, cbw, 2000) == 31, "Short CBW write")
        if data is None:
            data = bytes(device.read(0x82, size, 3000))
            check(len(data) <= size, "Oversize data")
        else:
            check(len(data) == size == device.write(1, data, 2000), "Short service data")
        csw = bytes(device.read(0x82, 13, 2000))
        validate_status(csw, tag, size-len(data))
        log.append(dict(cbw=cbw.hex(), length=len(data), csw=csw.hex()))
        return data
    return exchange


@contextmanager
def live(bus, address):
    try:
        import usb.core
        import usb.util
    except ImportError as exc:
        raise RuntimeError("Install pyusb and a libusb backend for --live, or use --volume on Windows") from exc
    matches = [d for d in usb.core.find(find_all=True, idVendor=VID, idProduct=PID)
               if d.bus == bus and d.address == address]
    check(len(matches) == 1, "Expected exactly one selected camera")
    dev = matches[0]
    try:
        cfg = dev.get_active_configuration()
        interface = cfg[(0, 0)]
        check(cfg.bConfigurationValue == 1 and cfg.bNumInterfaces == 1 and
              (interface.bInterfaceClass, interface.bInterfaceSubClass, interface.bInterfaceProtocol)
              == (8, 6, 80) and sorted((e.bEndpointAddress, e.bmAttributes, e.wMaxPacketSize)
                                      for e in interface) == [(1, 2, 64), (130, 2, 64)], "USB layout")
        usb.util.claim_interface(dev, 0)
        try:
            yield dev
        finally:
            usb.util.release_interface(dev, 0)
    finally:
        usb.util.dispose_resources(dev)


def inspect(images, full, selected=None, service=False):
    result = evidence(images)
    result["live"] = selected is not None
    if full:
        result["controller"] = fifo_test(images)
    if selected is not None:
        log = []
        with live(*selected) as dev:
            result["reply"] = probe(exchange_for(dev, log), service)
        result["transactions"] = log
    else:
        check(not service, "GetDeviceInfo needs --live BUS ADDRESS or --volume X:")
        result["inquiry_cbw"] = request(1, bytes.fromhex("120000002400"), 36, True).hex()
    return result
