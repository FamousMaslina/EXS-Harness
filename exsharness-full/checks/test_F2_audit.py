"""Opt-in Full SU-525 audit. Each native run uses an isolated, read-only worker."""
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch


HERE = Path(__file__).resolve()
sys.path.insert(0, str(HERE.parents[1]))
LOAD, STORE = 0x800A40F8, 0x800A6F0C
PADDING = 0x802A4D40
FAULTS = {
    "fetch": (PADDING, ()),
    "return-page": (LOAD, (0x81FFF100,)),
    "padding": (LOAD, (PADDING,)),
    "unaligned": (LOAD, (0x802B9411,)),
    "read-only": (STORE, (LOAD, 0x1234)),
}


def read_only(event, args):
    if event == "open" and ("fpupdate.dat" in str(args[0]).lower() or
                            args[2] & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND)):
        raise AssertionError("Unexpected host file access")


def run_worker(action):
    from c2re.f810_xd import Flow, Machine, UI, checked_source

    sys.addaudithook(read_only)
    image = checked_source()
    stock = image.data[512:]
    assert len(stock) == 0x7d0000
    # lw v0,0(a0) and sw a1,0(a0), each followed by jr ra / nop.
    assert image.read(LOAD, 12) == bytes.fromhex("0000828c 0800e003 00000000")
    assert image.read(STORE, 12) == bytes.fromhex("000085ac 0800e003 00000000")
    cls = Flow if action == "missing" else Machine
    options = {} if action == "control" else {"audit": True}
    machine = cls(image, None, stock, **options)
    if action in FAULTS:
        entry, args = FAULTS[action]
        try:
            machine.invoke(entry, *args)
        except ValueError as exc:
            return {"refused": str(exc)}
        raise AssertionError("Audit accepted an invalid access")

    result = {}
    if action == "missing":
        machine.start()
        assert machine.send(3) != 3
        result.update(gate=machine.events[-2], error=machine.word(UI + 96), trace=machine.trace)
    elif action == "aliases":
        machine.invoke(STORE, 0x802B9410, 0x12345678)
        result["value"] = machine.invoke(LOAD, 0xA02B9410)
    else:
        machine.init()
        table = machine.get(0x802B9410, 135 * 8)
        result.update(descriptors=sha256(table).hexdigest(), status=machine.status)
    assert machine.nor.data == stock and not machine.nor.program and not machine.nor.erases
    if options:
        result["audit"] = machine.audit
    return result


def guarded_worker(action):
    import unicorn as uc

    add = uc.Uc.hook_add

    def direct(cpu, kind, *args, **kwargs):
        if kind & (uc.UC_HOOK_MEM_WRITE | uc.UC_HOOK_TLB_FILL):
            raise AssertionError("Unsafe MIPS delay-slot instrumentation")
        return add(cpu, kind, *args, **kwargs)

    with patch.object(uc.Uc, "hook_add", direct), patch.object(
            uc.Uc, "ctl_set_tlb_mode", side_effect=AssertionError("Expected direct R4000 MMU")):
        return run_worker(action)


class AuditTests(unittest.TestCase):
    def replay(self, action):
        child = subprocess.run([sys.executable, "-B", str(HERE), "--worker", action],
                               timeout=40, capture_output=True)
        self.assertEqual(child.returncode, 0, child.stderr.decode(errors="replace"))
        self.assertEqual(child.stderr, b"")
        return json.loads(child.stdout)

    def test_init_matches_sparse_control(self):
        control = self.replay("control")
        self.assertEqual(control["status"], 0)
        audited = self.replay("init")
        counts = audited.pop("audit")
        self.assertEqual(audited, control)
        for key in ("instructions", "loads", "stores"):
            self.assertGreater(counts[key], 0)

    def test_missing_file(self):
        row = self.replay("missing")
        self.assertEqual(row["gate"], ["ui", "0x603"])
        self.assertEqual(row["error"], 2)
        self.assertEqual(row["trace"], [["open", "A:\\FPUPDATE.DAT"]])
        self.assertGreater(row["audit"]["loads"], 0)

    def test_valid_aliases(self):
        row = self.replay("aliases")
        self.assertEqual(row["value"], 0x12345678)
        self.assertEqual(row["audit"]["loads"], 1)
        self.assertEqual(row["audit"]["stores"], 1)

    def test_mapped_access_faults(self):
        for name, (pc, args) in FAULTS.items():
            with self.subTest(case=name):
                message = self.replay(name)["refused"].lower()
                address = args[0] if args else pc
                self.assertRegex(message, rf"0x(?:{address:x}|{address & 0x1fffffff:x})\b")


if __name__ == "__main__":
    if sys.argv[1:2] == ["--worker"]:
        print(json.dumps(guarded_worker(sys.argv[2])))
    else:
        unittest.main()
