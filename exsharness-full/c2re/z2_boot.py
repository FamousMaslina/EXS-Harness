"""Private SX745 boot fragments. Code and physical readback are guest read-only."""

from hashlib import sha256
import struct
import unicorn as u
from unicorn import arm_const as a
from . import z2, z2_media as m

R, PC, LR, SP = a.UC_ARM_REG_R0, a.UC_ARM_REG_PC, a.UC_ARM_REG_LR, a.UC_ARM_REG_SP
STACK, RESET_SP, STOP = 0x7FEE00, 0x7FEFF0, 0x810000
rw = u.UC_PROT_READ | u.UC_PROT_WRITE
rx = u.UC_PROT_READ | u.UC_PROT_EXEC


def replay():
    if not __debug__ or u.__version__ != "2.1.4":
        raise RuntimeError("Use assertions and Unicorn 2.1.4")
    path = z2.ROOT / "fw/z2/readback.bin"
    image = m.checked(path, "8f4248e60c82ed7cecf87087080e512eae02dbd4612c69c5c853a761fffc78cd")
    stock = z2.read_image()
    boot = image[:65536]

    def word(i):
        return struct.unpack_from("<I", image, i)[0]

    def machine(full=False):
        cpu = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_ARM)
        mem = image if full else boot
        cpu.mem_map(0, len(mem), rx)
        cpu.mem_write(0, mem)
        cpu.mem_map(0x7BD000, 0x17000, rw)
        cpu.mem_map(0x7FE000, 0x1000, rw)
        cpu.mem_map(STOP, 4096, rx)
        cpu.mem_write(STOP, bytes.fromhex("feffffea"))
        return cpu

    def run(cpu, start, end=STOP, args=(), delta=0, budget=150000):
        for i in range(13):
            cpu.reg_write(R + i, args[i] if i < len(args) else 0)
        cpu.reg_write(SP, STACK)
        cpu.reg_write(LR, STOP)
        z2.run_arm(cpu, start, end, timeout=3000000, count=budget)
        assert cpu.reg_read(PC) == end and cpu.reg_read(SP) == STACK - delta, (
            hex(start),
            hex(cpu.reg_read(PC)),
            hex(cpu.reg_read(SP)),
        )
        return cpu.reg_read(R)

    def reset():
        cases = []
        first = word(0x10000)
        second = word(0x10004)
        ff = 0xFFFFFFFF
        for x, y, marker in [
            (first, second, 0),
            (ff, second, 0),
            (first, ff, 0),
            (ff, ff, ff),
            (first, second, ff),
            (0, 0, ff),
            (first ^ 1, second ^ 1, 0),
        ]:
            for port in (0xFF, 0xFB):
                cpu = machine(True)
                cpu.mem_write(0x10000, struct.pack("<II", x, y))
                cpu.mem_write(0x1F7FFC, struct.pack("<I", marker))
                for base in (0xF0033000, 0xF00D0000):
                    cpu.mem_map(base, 4096, rw)
                cpu.mem_write(0xF0033008, struct.pack("<I", port))
                reads = []
                writes = []

                def trace(c, t, addr, size, val, _):
                    if t == u.UC_MEM_READ:
                        if addr >= 65536 and not 0x7FE000 <= addr < 0x7FF000:
                            reads.append(addr)
                    elif not 0x7FE000 <= addr < 0x7FF000:
                        writes.append((addr, val))

                cpu.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, trace)
                expected = 0x1068 if x == ff or y == ff or not port & 4 else 0x10000
                z2.run_arm(cpu, 0, expected, count=250, timeout=250000)
                assert cpu.reg_read(PC) == expected and cpu.reg_read(SP) == RESET_SP
                assert reads == [0xF0033008, 0x10000] + ([] if x == ff else [0x10004])
                assert writes[-2:] == [(0xF0033000, 0xDF), (0xF0033000, 0xDB)]
                assert [i for i, v in writes[:-2]] == [0xF00D0000, 0xF00D0010] + [0xF00D0014] * 3
                cases.append(
                    dict(
                        opening=[hex(x), hex(y)],
                        completion=hex(marker),
                        port=hex(port),
                        pc=hex(expected),
                        reads=[hex(i) for i in reads],
                    )
                )
        return cases

    def init():
        cpu = machine()
        cpu.mem_map(0x107BC000, 4096, rw)
        cpu.mem_map(0x8100000, 4096, rw)
        cpu.mem_write(0x7BD000, b"\xa5" * 0x17000)
        run(cpu, 0xC74, 0xD98)
        assert not any(cpu.mem_read(0x7BD000, 0x163D0))
        regions = []
        for row in (0xFD4C, 0xFD58, 0xFD64):
            dest, src, n = struct.unpack_from("<III", boot, row)
            n = (n // 4 + 1) * 4
            assert bytes(cpu.mem_read(dest, n)) == boot[src : src + n]
            regions.append([hex(src), hex(dest), hex(n)])
        assert word(0xA9CC) == 0x107BC820 and 0xF3E8 + 0x820 == 0xFC08
        return cpu, regions

    def events(cpu):
        cases = []
        # Only use a locally supplied event byte. Do not model its physical cause.
        for event in [0x04, 0x10, 0x13, 0x14, 0x15, 0x18, 0x24]:
            cpu.mem_write(0x7C040C, struct.pack("<HHBB", 0, 2, event, 0))
            cpu.mem_write(0x7D2C1B, b"\x01")
            cpu.mem_write(STACK + 4, b"\x03\x01")
            run(cpu, 0xA460, 0xA51C)
            msg = bytes(cpu.mem_read(cpu.reg_read(R + 1), 5))
            assert msg[2:4] == bytes([event >> 4, event & 15])
            cpu.mem_write(0x7C0500, msg)
            cpu.mem_write(STACK + 4, struct.pack("<I", 0x7C0500))
            run(cpu, 0xAC10, 0xAC40)
            cpu.reg_write(SP, STACK)
            target = 0xB794 if event == 0x14 else 0xAC54
            z2.run_arm(cpu, 0xAC44, target, count=40, timeout=250000)
            assert cpu.reg_read(PC) == target and cpu.reg_read(SP) == STACK - (
                4 if event == 0x14 else 0
            )
            if event == 0x14:
                assert cpu.reg_read(R) == 3
            cases.append(dict(event=hex(event), stop=hex(target)))
        return cases

    def descriptors(cpu):
        # Entry after the setup packet fetch, stop before the send.
        run(cpu, 0x8FB8, args=(255,))
        cpu.mem_map(0xF00C0000, 4096, rw)
        buf = 0x7C0800
        cpu.mem_write(0x7C059C, struct.pack("<I", buf))
        result = {}
        for dtype, idx, n, end in [
            (1, 0, 18, 0x9254),
            (2, 0, 32, 0x9388),
            (3, 1, 12, 0x9498),
            (3, 2, 42, 0x9504),
            (1, 0, 8, 0x9254),
        ]:
            cpu.mem_write(buf, b"\xa5" * 128)
            cpu.mem_write(0x7C05D0, struct.pack("<BBHHH", 0x80, 6, dtype * 256 + idx, 0, n))
            assert run(cpu, 0x915C, end) == buf and cpu.reg_read(R + 1) == n
            data = bytes(cpu.mem_read(buf, n))
            if dtype == 3:
                assert data[:2] == bytes((n, 3))
                val = data[2:].decode("utf-16le")
                assert val == {1: "SANYO", 2: "SANYO DSC (for BOOT)"}[idx]
                result["string" + str(idx)] = val
            else:
                expected = bytes.fromhex(
                    "12011001ffffff0874040100000101020001"
                    if dtype == 1
                    else "09022000010100c0000904000002ffffff000705040240000007058302400000"
                )
                assert data == expected[:n], data.hex()
                result[f"type{dtype}_{n}"] = data.hex()
        return result

    def parser():
        rows = []
        for label, data in [
            ("factory", stock),
            ("wrong model", stock.replace(b"SX745", b"SX000", 1)),
            ("bad sum", stock[:-1] + bytes([stock[-1] ^ 1])),
        ]:
            cpu, _ = init()
            cpu.mem_map(0x1020F000, 0x1E5000, rw)
            stage = 0x1020F80C
            cpu.mem_write(stage, data)
            check = run(cpu, 0xBFD4, args=(1,))
            if label == "wrong model":
                assert check == 0xFFFFFFFF
                rows.append(dict(case=label, model="rejected"))
                continue
            assert check == 1 and bytes(cpu.mem_read(0x7C2E24, 3)) == b"79\0"
            # Run through the native payload sum. The installed writer is never called.
            end = 0xBFB4 if label == "factory" else STOP
            ret = run(cpu, 0xBE6C, end, (1,), delta=40 if end != STOP else 0, budget=15000000)
            if label == "bad sum":
                assert ret == 0xFFFFFFFF
                rows.append(dict(case=label, sum="rejected"))
                continue
            fields = struct.unpack("<III", cpu.mem_read(stage - 12, 12))
            assert fields == (len(stock) - 96, 0x10000, stage + 96)
            cpu.mem_protect(0x107BC000, 4096, rx)
            run(cpu, 0xA9B4, 0x107BC820, delta=12)
            # Isolate the exit after all flash operations. Never run the worker body.
            run(cpu, 0x107BC000 + 0xFCA8 - 0xF3E8, 0, delta=8)
            rows.append(
                dict(
                    case=label,
                    stop=hex(end),
                    handoff=[hex(i) for i in fields],
                    worker="0x107bc820",
                    isolated_exit="0x0",
                )
            )
        return rows

    def sd():
        # Reuse the private V0.1 sector callback, replacing the test volume with
        # an ordinary FIRMWARE/BIN directory. Let the real detection code run.
        class Card(m.Media):
            def hook(self, cpu, pc, size, user):
                if pc == 0x1990CC:
                    return
                assert pc in (0x41798, 0xDB99C, 0x37730), hex(pc)
                super().hook(cpu, pc, size, user)

        card = Card("factory", image)
        card.blocks[m.ROOTDIR] = m.entry(b"FIRMWARE   ", 16, 2, 0).ljust(512, b"\0")
        card.blocks[m.FIRST] = (
            m.entry(b".          ", 16, 2, 0)
            + m.entry(b"..         ", 16, 0, 0)
            + m.entry(b"FIRMWAREBIN", 32, 3, len(stock))
            + bytes(416)
        )
        count = (len(stock) + 4095) // 4096
        fat = bytearray(512 * m.LENGTH)
        for k in range(3 + count):
            struct.pack_into("<H", fat, 2 * k, 0xFFFF if k < 3 or k == count + 2 else k + 1)
        for i in range(m.LENGTH):
            card.blocks[m.FAT + i] = card.blocks[m.FAT + m.LENGTH + i] = bytes(
                fat[512 * i : 512 * i + 512]
            )
        for i in range(0, len(stock), 512):
            card.blocks[m.FIRST + 8 + i // 512] = stock[i : i + 512].ljust(512, b"\0")
        cpu, put = card.machine(90)
        cpu.mem_write(0x10000, stock[96:])
        cpu.mem_write(0x1F3248, b"\xff" * (0x1F7FFC - 0x1F3248))
        cpu.mem_write(0x1FD81B0, stock[0x1F0794 - 0x10000 + 96 : 0x1F0794 - 0x10000 + 96 + 0x1CFC])
        cpu.mem_map(0x1020F000, 0x1E5000, rw)
        cpu.mem_map(0x11FBC000, 4096, rx)
        cpu.mem_write(0x11FBC000, image[0x1F248C : 0x1F248C + 0x984])
        # Presence and mounted storage are synthetic. Stock first checks the header.
        put(0x1FC2190, 1)
        put(0x1FD3D50, 1, 1)  # invalidate root listing so 0x44b60 rereads the root
        cpu.reg_write(LR, 0x1603C4)
        cpu.reg_write(R, 0)
        z2.run_arm(cpu, 0x1990CC, 0x1603C4, timeout=1000000, count=400000)
        assert (
            cpu.reg_read(PC) == 0x1603C4 and cpu.reg_read(SP) == m.STACK and cpu.reg_read(R) == 1
        ), (hex(cpu.reg_read(PC)), hex(cpu.reg_read(R)), card.opens, card.reads)
        assert bytes(cpu.mem_read(0x1FD0650, 4)) == bytes((0, 0, 0, m.ROOTDIR))
        cpu.reg_write(R, 0)
        z2.run_arm(cpu, 0x198E78, 0x1990A0, timeout=5000000, count=16000000)
        assert cpu.reg_read(PC) == 0x1990A0 and cpu.reg_read(SP) == m.STACK - 52
        assert card.opens == [("FIRMWAREBIN", 0)] * 2 and card.writes == 0
        fields = struct.unpack("<III", cpu.mem_read(0x1020F800, 12))
        assert fields == (len(stock) - 96, 0x10000, 0x1020F86C)
        assert bytes(cpu.mem_read(0x1020F80C, len(stock))) == stock
        # Skip peripheral calls. Stop on entry, then test only the isolated exit.
        z2.run_arm(cpu, 0x1990AC, 0x11FBC820, count=20, timeout=250000)
        assert cpu.reg_read(PC) == 0x11FBC820 and cpu.reg_read(SP) == m.STACK - 64
        z2.run_arm(cpu, 0x11FBC000 + 0x1F2D6C - 0x1F248C, 0x10000, count=40, timeout=250000)
        assert cpu.reg_read(PC) == 0x10000 and cpu.reg_read(SP) == m.STACK - 72
        return dict(
            opens=card.opens,
            sectors=card.reads,
            staged_sha256=sha256(stock).hexdigest(),
            handoff=[hex(i) for i in fields],
            worker="0x11fbc820",
            isolated_exit="0x10000",
        )

    def high():
        cpu = machine(True)
        cpu.mem_map(0x1FBE000, 0x2000, rw)
        run(cpu, 0xDDA94, 0xDDABC, delta=16)
        records = []
        for addr, dest, size in [(0x1F8000, 0x1FBE380, 0xED0), (0x1FA000, 0x1FBE1B8, 0x1C8)]:
            assert bytes(cpu.mem_read(dest, size)) == image[addr : addr + size]
            expected = sum(struct.unpack_from("<510H", image, addr + 4))
            assert word(addr) == expected
            # Run only the sum loop between the two controller calls.
            run(cpu, 0x456A4, 0x456DC, args=(0, 0, 0, 0, 0, addr))
            assert cpu.reg_read(R + 4) == expected
            records.append(
                dict(
                    address=hex(addr),
                    ram=hex(dest),
                    bytes=size,
                    sum=hex(expected),
                    sha256=sha256(image[addr : addr + size]).hexdigest(),
                )
            )
        tables = []
        for addr, n in [(0x1F80B0, 461), (0x1F8CCC, 64), (0x1F8DD0, 64)]:
            assert word(addr - 4) == n
            x, y = zip(*struct.iter_unpack("<HH", image[addr : addr + 4 * n]))
            tables.append(dict(start=hex(addr), count=n, x=[min(x), max(x)], y=[min(y), max(y)]))
        before = bytes(cpu.mem_read(0x1FBE380, 0xED0))
        run(cpu, 0xE4D20)
        assert bytes(cpu.mem_read(0x1FBE380, 0xED0)) == before
        assert word(0x1F87E4) == 0xFFFFFFFF and word(0x1F88E4) == 0xFFFFFFFF
        half = lambda p: struct.unpack_from("<H", image, p)[0]
        fields = {
            "AGC": [half(0x1F8000 + i) for i in (0x18, 0x1A, 0x1C, 0x1E, 0x8B4)],
            "RAW_MODE": hex(half(0x1F88CE)),
            "MONIT_REC_MODE": hex(half(0x1F89F4)),
            "AF_reference": word(0x1F8014),
            "backlash": half(0x1F89C4),
        }
        assert fields["AGC"] == [189, 358, 527, 696, 864]
        assert word(0x1FA004) == 0xFFFFFFF0
        assert image[0x1FA106:0x1FA10E] == image[0x1BAFA4:0x1BAFAC] == b"v745-79\0"
        assert image[0x1FA127:0x1FA12D] == b"SX745\0"
        assert word(0x1F7FFC) == 0
        erased = []
        for start, end in [
            (0xFD70, 0x10000),
            (0x1F4204, 0x1F7FFC),
            (0x1F8ED0, 0x1FA000),
            (0x1FA1C8, 0x200000),
        ]:
            assert image[start:end] == b"\xff" * (end - start)
            erased.append([hex(start), hex(end), end - start])
        return dict(records=records, fields=fields, tables=tables, erased_exclusive=erased)

    def literal_transfers(start, end):
        # ARM LDR Rd,[PC,+/-imm] immediately followed by BX Rd or MOV PC,Rd.
        transfers = {}
        for pc in range(start, end - 4, 4):
            x = word(pc)
            if x & 0x0F7F0000 != 0x051F0000:
                continue
            reg = (x >> 12) & 15
            if word(pc + 4) & 0xFFFFFFF not in (0x12FFF10 + reg, 0x1A0F000 + reg):
                continue
            loc = pc + 8 + (x & 4095) * (1 if x & 0x800000 else -1)
            assert 0 <= loc < len(image) - 3
            transfers[hex(pc + 4)] = hex(word(loc))
        return transfers

    def scan():
        # Static leads, including the code copied into RAM. No unrestricted CFG claim.
        branches = []
        for i in range(0, 65536, 4):
            op = word(i)
            if op & 0xE000000 == 0xA000000:
                j = i + 8 + ((op & 0x7FFFFF) - (op & 0x800000)) * 4
                if 0x10000 <= j < 0x200000:
                    branches.append((i, j))
        assert not branches
        for addr in [0x37730, 0x3CD64, 0x41798, 0x429E0, 0xEB1E0, 0x1F0770, 0x1F077C]:
            assert struct.pack("<I", addr) not in boot
        assert not any(word(i) >> 16 == 0xF0A0 for i in range(0, 65536, 4))
        names = [
            "FIRMWARE",
            "FAT12",
            "FAT16",
            "DCIM",
            "DISKBOOT",
            "AUTOEXEC",
            "BOOTDISK",
            "CHDK",
            "PS.FIR",
            "SCRIPT",
        ]
        for token in names:
            for enc in ["ascii", "utf-16le"]:
                assert token.encode(enc) not in boot.upper()
        for i, j in [
            (0x110, 0xFD8),
            (0x1074, 0xBB8),
            (0x1100, 0xF08),
            (0xABDC, 0xAB54),
            (0xAC9C, 0xB794),
            (0xB804, 0xB824),
            (0xBA00, 0xB1D4),
            (0xB64C, 0xBFD4),
            (0xB660, 0xBE6C),
            (0xBFC0, 0xA9B4),
            (0xA9B8, 0xA9C4),
            (0xFC20, 0xF720),
            (0xFC74, 0xFB24),
            (0xFC90, 0xFB94),
            (0x382CC, 0x3CD64),
            (0x3CD9C, 0x3B104),
        ]:
            assert word(i) == 0xEB000000 | (((j - i - 8) // 4) & 0xFFFFFF)
        assert word(0xFD4) == 0xABD4 and word(0x120) == 0x1068
        boot_targets = literal_transfers(0, 0x10000)
        assert boot_targets == {
            "0x424": "0x8100000",
            "0xa9c8": "0x107bc820",
            "0xab34": "0x107bc0c0",
            "0xf67c": "0xab3c",
        }
        app_targets = literal_transfers(0x10000, 0x1A0000)
        assert set(app_targets.values()) == {"0x8100000", "0x11fbc000", "0x11fbc0c0", "0x11fbc820"}
        opens = [
            hex(pc)
            for pc in range(0x10004, 0x1A0000, 4)
            if word(pc - 4) == 0xE3A0002C
            and word(pc) == (0xEB000000 | (((0xEB1E0 - pc - 8) // 4) & 0xFFFFFF))
        ]
        assert opens == ["0x11d988", "0x198ea4", "0x199170", "0x199494"]
        return dict(
            direct_branches_to_application=branches,
            absent_boot_strings=names,
            literal_transfers_boot=boot_targets,
            literal_transfers_app=app_targets,
            immediate_name_opens=opens,
            application_sd_literals=sum(
                word(i) >> 16 == 0xF0A0 for i in range(0x3829C, 0x3DBEC, 4)
            ),
        )

    report = dict(
        image=sha256(image).hexdigest(),
        boot=sha256(boot).hexdigest(),
        hardware=False,
        unicorn=u.__version__,
        reset=reset(),
    )
    cpu, report["relocations"] = init()
    report.update(
        events=events(cpu), usb=descriptors(cpu), parser=parser(), high=high(), scan=scan(), sd=sd()
    )
    report.update(
        scope="One captured CPU window, simulated control pages and controller event. No USB connection, flash execution or physical recovery.",
        flash_programmed=False,
    )
    if path.read_bytes() != image or z2.read_image() != stock:
        raise RuntimeError("Z2 boot inputs changed during replay")
    return report
