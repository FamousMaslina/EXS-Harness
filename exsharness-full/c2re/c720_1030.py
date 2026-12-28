"""Opt-in camera backup profile. Keep the 1.036 service package independent."""

from . import c720 as cam, st20
from .firmware import ROOT

HOME = ROOT / "fw/c720uz/1030"
PINS = {
    "S0031000.bin": "337117ac04a940d5a0d13e774b466f3373fc8b38192f93d6e74512f3a451f71d",
    "E0031030.bin": "e125e9d5d10f7fec39396c882787eb18630bf51b3e65dde72bbe645b60f58f3d",
    "USER-1030-code.bin": "abb1372a58085141315ab36845273f61b5656c2e8549d3448d7eab808b9d2d7a",
    "USER-1030-data.bin": "a184e5a6bb8748cb183e6f5c20eaf814c8b90956ca691232472e8d6a861f2abb",
}


class Installed:
    """Hash both raw components and decoded spans. Never load device calibration."""

    def __init__(self, directory=HOME):
        if not __debug__:
            raise RuntimeError("Run ST20 research fixtures with assertions enabled")
        boot = (directory / "S0031000.bin").read_bytes()
        raw = (directory / "E0031030.bin").read_bytes()
        cam.check(
            cam.digest(boot) == PINS["S0031000.bin"] and cam.digest(raw) == PINS["E0031030.bin"],
            "Expected pinned S0031000 / E0031030 image pair",
        )
        code, data = cam.unpack(raw[:0xE0000]), cam.unpack(raw[0xE0000:])
        cam.check(
            cam.digest(code) == PINS["USER-1030-code.bin"]
            and cam.digest(data) == PINS["USER-1030-data.bin"],
            "Decoded USER 1.030 mismatch",
        )
        self.rom = ((cam.BOOT, boot), (cam.USER, code), (cam.DATA, data))
        cam.check(not any(cam.word_sum(blob) for _, blob in self.rom), "Invalid component sum")

    def bus(self, device=None):
        return st20.Bus(self.rom, cam.RAM, device)
