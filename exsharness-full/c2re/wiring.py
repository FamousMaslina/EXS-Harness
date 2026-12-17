"""I-12/I-15 signal constraints. These objects do not invent ASIC MMIO addresses."""
from dataclasses import dataclass
from .nand import DeviceError


@dataclass
class SharedBus:
    owner: str = "cpu"  # Explicit initialized-fixture assumption.
    cben: bool = True   # /G high: isolated. Actual power-up level is unknown.
    cdir: bool = True   # A=D0..7 -> B=FD0..7 when high.

    def transfer(self, *, host=None, card=None):
        if self.cben:
            raise DeviceError("IC141 is isolated (CBEN high)")
        if self.owner != "cpu":
            raise DeviceError("CPU NAND transaction without shared-bus ownership")
        if self.cdir:
            if host is None or card is not None:
                raise DeviceError("IC141 host-to-card direction/contention mismatch")
            value = host
        else:
            if card is None or host is not None:
                raise DeviceError("IC141 card-to-host direction/contention mismatch")
            value = card
        if not 0 <= value <= 255:
            raise DeviceError("IC141 transfers one D0..D7 byte")
        return value

    def external_cpu_strobe(self):
        raise DeviceError("ASISEL is drawn low: external AS# into CPU decode during grant is prohibited")


class OutputLatch:
    # Q7 is a transistor input to RDY, not a proven equal-polarity RDY level.
    NETS = ("SHZAF", "BL_PSAVE", "LDIN1", "LDIN2", "LDIN3", "LDIN4", "TRIG", "RDY_driver")

    def __init__(self):
        self.value = None
        self.clock_level = None
        self.edges = 0

    def clock(self, level, data):
        if not isinstance(level, bool) or not 0 <= data <= 255:
            raise ValueError("Boolean PPCS level and one whole output byte required")
        if self.clock_level is False and level is True:
            self.value = data
            self.edges += 1
        self.clock_level = level

    def pulse(self, data):
        self.clock(False, data)
        self.clock(True, data)

    def outputs(self):
        return {net: None if self.value is None else self.value >> bit & 1
                for bit, net in enumerate(self.NETS)}


class BoardSignals:
    def __init__(self):
        self.srst = False
        self.arst = False
        self.nor_reset = False
        self.bus = SharedBus()
        self.latch = OutputLatch()

    def main_reset(self, asserted):
        # IC301/64 -> IC101/124 AND IC121/13. No connection to IC106 /CLR.
        self.srst = self.nor_reset = bool(asserted)

    def asic_reset(self, asserted):
        # IC301/63 -> IC102/222. SDRAM/controller state must be reestablished.
        self.arst = bool(asserted)
        if asserted:
            self.bus.cben = True

    def interrupt_wiring(self):
        return {"ASIC_IRL1": "IC101/118 IRL2/IRQ14", "ASIC_IRL0": "IC101/119 IRL1/IRQ13",
                "CPU_OVF": "IC101/120 IRL0/IRQ12", "delivery_mode": "unmodeled"}
