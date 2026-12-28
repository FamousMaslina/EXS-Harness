"""USER 1.030 result translation and bounded, synthetic AF metric delivery."""

from struct import Struct

from . import c720 as cam
from .c720_1030 import Installed

ROW = Struct("<h2xII4xI")
MAX_ROWS = 48  # Host recorder limit. No claim about device table capacity.


def translate(code, image=None):
    """Translate a completed worker return, never an intermediate status field."""
    if type(code) is not int or not 0 <= code <= 0xFFFFFFFF:
        raise ValueError("Worker return must be a word")
    bus = (image or Installed()).bus()
    return cam.call(bus, 0x4006FC04, [0xC00C3000, code], limit=128, seconds=1).a


class MetricTable:
    """The host binds a publication to the request that produced it.

    A guest completion marker can remain set while another pass starts.
    There is no guest sequence field here. A poll alone cannot prove freshness.
    """

    def __init__(self):
        self._active = None
        self._snapshot = None
        self._retry = False

    def begin(self):
        self._active = object()
        self._snapshot = None
        self._retry = False
        return self._active

    def _require_active(self, token):
        if token is None or token is not self._active:
            raise ValueError("Stale or canceled AF producer")

    def publish(self, token, raw, length, marker):
        self._require_active(token)
        if self._snapshot is not None:
            raise ValueError("AF pass already complete")
        if (
            type(length) is not int
            or length <= 0
            or length % ROW.size
            or length > ROW.size * MAX_ROWS
            or type(marker) is not int
            or marker != 1
            or not isinstance(raw, (bytes, bytearray, memoryview))
        ):
            raise ValueError("Invalid AF length or completion marker")
        view = memoryview(raw).cast("B")
        if len(view) < length:
            raise ValueError("Truncated AF row block")
        self._snapshot = bytes(view[:length])

    def read(self, token):
        self._require_active(token)
        if self._snapshot is None:
            raise ValueError("No fresh AF completion")
        return list(ROW.iter_unpack(self._snapshot))

    def retry(self, token):
        self.read(token)
        if self._retry:
            raise ValueError("Only one fallback pass is modeled")
        new = self.begin()
        self._retry = True
        return new

    def cancel(self, token):
        self._require_active(token)
        self._active = self._snapshot = None
