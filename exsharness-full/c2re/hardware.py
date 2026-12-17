"""Pinned evidence and deliberately limited C-2 firmware-facing board profile."""
from hashlib import sha256
from .firmware import ROOT

SCHEMATIC = "raw_documentation/ALL_PDFS_ARCH2/I_Others_v1.pdf"
SCHEMATIC_SHA256 = "c6b794b26066f903745e474c832955b3f3a43f74a8f3db243673e89cb91967ec"
REGISTERS = {
    0xA009B8: {"access": "read/write", "width": 4, "role": "storage dispatcher bit-0 latch fixture",
               "evidence": "both payloads 0x1d660..0x1d670, 0x1d85c..0x1d86c; pin meaning unresolved"},
    0xA0042C: {"access": "write", "width": 4, "role": "display enable fixture: 0 or 1",
               "evidence": "both payloads 0x133d4..0x1340c; I-12/I-13 display path, internal decode unknown"},
    0xA00930: {"access": "write", "width": 4, "role": "NAND phase: 4 command, 2 address, 0 data",
               "evidence": "both payloads 0x15de4..0x15e04 and 0x15e40..0x15ef8"},
    0xA019B0: {"access": "read", "width": 4, "role": "card-state fixture; bit 8 ready",
               "evidence": "both payloads 0x15bac..0x15bd0"},
    0xA01978: {"access": "read", "width": 4, "role": "card-signal fixture; bit 4 sampled/inverted",
               "evidence": "both payloads 0x15bd4..0x15be8"},
    0x08000000: {"access": "read/write", "width": 4, "role": "one low D0..D7 byte per word transaction",
                 "evidence": "both payloads 0x15df8, 0x15e6c, 0x15fb4; I-12 IC141/CN141"},
}
ENTRIES = {"signals": 0x15BA8, "command": 0x15CE8, "address": 0x15E10,
           "bytes": 0x15F78, "page": 0x15FDC}


def source_identities():
    path = ROOT / SCHEMATIC
    digest = sha256(path.read_bytes()).hexdigest()
    if digest != SCHEMATIC_SHA256:
        raise ValueError("C-2 schematic differs from the reviewed source")
    return {"schematic": {"path": SCHEMATIC, "sha256": digest, "sheets": ["I-10", "I-12", "I-13", "I-14", "I-15"]},
            "address_evidence": "pinned Global and Japan instruction bytes; see HARDWARE.md",
            "profile": "initialized storage/imaging fixtures and separate RAM updater; no whole-camera boot claim"}
