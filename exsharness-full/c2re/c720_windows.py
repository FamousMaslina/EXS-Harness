"""Windows class-driver path for the original Usb42Reg identity transaction."""
import ctypes as ct
from ctypes import wintypes as wt
import os
import re

from .c720 import check
from .c720_usb import HEADER, probe, vendor


class PassThrough(ct.Structure):
    _fields_ = [
        ("length", ct.c_uint16), ("status", ct.c_ubyte), ("path", ct.c_ubyte),
        ("target", ct.c_ubyte), ("lun", ct.c_ubyte), ("cmdlen", ct.c_ubyte),
        ("sense_len", ct.c_ubyte), ("direction", ct.c_ubyte), ("size", ct.c_uint32),
        ("seconds", ct.c_uint32), ("offset", ct.c_size_t), ("sense", ct.c_uint32),
        ("cmd", ct.c_ubyte*16),
    ]


def packet(tag, cmd, size, data):
    # This is deliberately not a generic SCSI command interface.
    allowed = {
        1: (bytes.fromhex("120000002400"), 36, None),
        2: (vendor(0xc0, 12), 12, HEADER.pack(12, 1, 0x1001, 1)),
        3: (vendor(0xc2, 4096), 4096, None),
        4: (vendor(0xc3, 12), 12, None),
    }
    check(allowed.get(tag) == (cmd, size, data), "Unexpected identity transaction")
    buf = ct.create_string_buffer(128+size)
    header = PassThrough.from_buffer(buf)
    header.length = ct.sizeof(header)
    header.cmdlen, header.direction = len(cmd), int(data is None)
    header.sense, header.sense_len = 64, 32
    header.offset, header.size, header.seconds = 128, size, 4
    header.cmd[:len(cmd)] = cmd
    if data:
        buf[128:128+size] = data
    return buf, header


def windows_probe(volume, service):
    check(re.fullmatch(r"[a-zA-Z]:", volume) and os.name == "nt", "Expected one Windows drive letter")
    k = ct.WinDLL("kernel32", use_last_error=True)
    k.GetDriveTypeW.argtypes = [wt.LPCWSTR]
    k.GetDriveTypeW.restype = wt.UINT
    k.CreateFileW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, ct.c_void_p, wt.DWORD, wt.DWORD, wt.HANDLE]
    k.CreateFileW.restype = wt.HANDLE
    k.DeviceIoControl.argtypes = [wt.HANDLE, wt.DWORD, ct.c_void_p, wt.DWORD, ct.c_void_p,
                                  wt.DWORD, ct.POINTER(wt.DWORD), ct.c_void_p]
    k.DeviceIoControl.restype = wt.BOOL
    k.CloseHandle.argtypes = [wt.HANDLE]
    k.CloseHandle.restype = wt.BOOL
    check(k.GetDriveTypeW(volume+"\\") == 2, "Expected removable media")
    # IOCTL_SCSI_PASS_THROUGH requires both access flags even for INQUIRY.
    handle = k.CreateFileW("\\\\.\\"+volume, 0xc0000000, 3, None, 3, 0, None)
    if handle == wt.HANDLE(-1).value:
        raise ct.WinError(ct.get_last_error())
    log = []

    def ioctl(code, inp, out):
        returned = wt.DWORD()
        if not k.DeviceIoControl(handle, code, inp, ct.sizeof(inp), out, ct.sizeof(out),
                                 ct.byref(returned), None):
            raise ct.WinError(ct.get_last_error())
        return returned.value

    def exchange(tag, cmd, size, data):
        check(tag == len(log)+1, "Unexpected service order")
        buf, header = packet(tag, cmd, size, data)
        returned = ioctl(0x4d004, buf, buf)
        check(returned >= ct.sizeof(header) and header.status == 0 and header.offset == 128
              and header.size <= size, f"SCSI transfer failed at phase {tag}, status {header.status}")
        check(returned >= 128+header.size if data is None else header.size == size, "Short SCSI reply")
        log.append(dict(phase=tag, cdb=cmd.hex(), length=header.size))
        return buf[128:128+header.size]

    try:
        # STORAGE_DEVICE_DESCRIPTOR.BusType is a DWORD at byte 28.
        desc = ct.create_string_buffer(4096)
        check(ioctl(0x2d1400, ct.create_string_buffer(12), desc) >= 32 and
              int.from_bytes(desc[28:32], "little") == 7, "Volume is not USB storage")
        return dict(reply=probe(exchange, service), transactions=log, transport="Windows SPTI")
    finally:
        k.CloseHandle(handle)
