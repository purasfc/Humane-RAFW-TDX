"""/attest で返すログ (TD イベントログ / IMA ログ) の取得元。

ログの検証はここでは行わない (RP が RTMR を再計算して確認する)。
取得元は ATTESTER_LOG_SOURCE 環境変数 ("linux" / "dummy") で切り替えられる。
未指定なら Linux では本物、それ以外 (macOS など) ではダミーを使う。
"""

import os
import platform
from pathlib import Path
from typing import Protocol

CCEL_PATH = Path("/sys/firmware/acpi/tables/data/CCEL")
IMA_LOG_PATH = Path("/sys/kernel/security/ima/ascii_runtime_measurements")


class LogSource(Protocol):
    def get_event_log(self) -> bytes:
        """TD イベントログ (CCEL のバイナリ)。"""
        ...

    def get_ima_log(self) -> str:
        """IMA ログ (ascii_runtime_measurements のテキスト)。"""
        ...


class LinuxLogSource:
    def __init__(self, ccel_path: Path = CCEL_PATH, ima_log_path: Path = IMA_LOG_PATH):
        self.ccel_path = ccel_path
        self.ima_log_path = ima_log_path

    def get_event_log(self) -> bytes:
        return self.ccel_path.read_bytes()

    def get_ima_log(self) -> str:
        return self.ima_log_path.read_text(encoding="utf-8")


class DummyLogSource:
    def get_event_log(self) -> bytes:
        return b"Dummy TD event log data"

    def get_ima_log(self) -> str:
        return "Dummy IMA log data\n"


def default_log_source() -> LogSource:
    kind = os.environ.get("ATTESTER_LOG_SOURCE")
    if kind is None:
        kind = "linux" if platform.system() == "Linux" else "dummy"
    if kind == "linux":
        return LinuxLogSource()
    if kind == "dummy":
        return DummyLogSource()
    raise ValueError(f"unknown ATTESTER_LOG_SOURCE: {kind!r} (expected 'linux' or 'dummy')")
