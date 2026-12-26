"""/attest で返す TD イベントログ (CCEL) の取得元。

ログの検証はここでは行わない。RP は CCEL から RTMR[0..2] を再計算して照合する。
取得元は ATTESTER_LOG_SOURCE 環境変数 ("linux" / "dummy") で切り替えられる。
未指定なら Linux では本物、それ以外 (macOS など) ではダミーを使う。
"""

import os
import platform
import struct
from pathlib import Path
from typing import Protocol

CCEL_PATH = Path("/sys/firmware/acpi/tables/data/CCEL")


class LogSource(Protocol):
    def get_event_log(self) -> bytes:
        """TD イベントログ (CCEL のバイナリ)。"""
        ...


class LinuxLogSource:
    def __init__(self, ccel_path: Path = CCEL_PATH):
        self.ccel_path = ccel_path

    def get_event_log(self) -> bytes:
        return self.ccel_path.read_bytes()


def build_empty_ccel(padding: int = 64) -> bytes:
    """イベントが 1 つも無い CCEL (先頭の Spec ID イベント + 0xFF の埋め草)。

    RTMR を再計算すると全部ゼロになり、RTMR がゼロのダミー quote と一致する。
    Spec ID の中身は GCP の TDX VM の CCEL と同じ (SHA384 のみ)。
    """
    spec_id = (
        b"Spec ID Event03\x00"
        + struct.pack("<IBBBBI", 0, 0, 2, 0, 2, 1)  # platformClass, minor, major, errata, uintnSize, numAlgs
        + struct.pack("<HH", 0x000C, 48)            # SHA384, 48 バイト
        + b"\x00"                                   # vendorInfoSize
    )
    header = struct.pack("<II", 1, 0x3) + bytes(20) + struct.pack("<I", len(spec_id))  # EV_NO_ACTION
    return header + spec_id + b"\xff" * padding


class DummyLogSource:
    def get_event_log(self) -> bytes:
        return build_empty_ccel()


def default_log_source() -> LogSource:
    kind = os.environ.get("ATTESTER_LOG_SOURCE")
    if kind is None:
        kind = "linux" if platform.system() == "Linux" else "dummy"
    if kind == "linux":
        return LinuxLogSource()
    if kind == "dummy":
        return DummyLogSource()
    raise ValueError(f"unknown ATTESTER_LOG_SOURCE: {kind!r} (expected 'linux' or 'dummy')")
