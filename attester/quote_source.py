"""/attest で返す TDX quote の取得元。

取得元は ATTESTER_QUOTE_SOURCE 環境変数 ("tdx" / "dummy") で切り替えられる。
未指定なら /dev/tdx_guest があれば本物 (tdx)、無ければダミーを使う。
"""

import os
from pathlib import Path
from typing import Protocol

from dummy_quote import build_dummy_quote

TDX_GUEST_DEVICE = Path("/dev/tdx_guest")


class QuoteSource(Protocol):
    def get_quote(self, report_data: bytes) -> bytes:
        """REPORTDATA (64 バイト) を埋め込んだ quote を返す。"""
        ...


class TdxQuoteSource:
    """libtdxwrapper.so (libtdx_attest) で本物の quote を取得する。TDX ゲスト専用。"""

    def get_quote(self, report_data: bytes) -> bytes:
        # tdx_wrapper は import 時に libtdxwrapper.so を読むので、使うときだけ import する
        from tdx_wrapper import get_tdx_quote

        return get_tdx_quote(report_data)


class DummyQuoteSource:
    """本物の quote v4 と同じ配置のダミー (REPORTDATA は offset 568)。署名は無い。"""

    def get_quote(self, report_data: bytes) -> bytes:
        return build_dummy_quote(report_data)


def default_quote_source() -> QuoteSource:
    kind = os.environ.get("ATTESTER_QUOTE_SOURCE")
    if kind is None:
        kind = "tdx" if TDX_GUEST_DEVICE.exists() else "dummy"
    if kind == "tdx":
        return TdxQuoteSource()
    if kind == "dummy":
        return DummyQuoteSource()
    raise ValueError(f"unknown ATTESTER_QUOTE_SOURCE: {kind!r} (expected 'tdx' or 'dummy')")
