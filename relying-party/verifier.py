"""quote の署名・TCB 検証 (差し替え可能)。

RP_VERIFIER 環境変数 ("qvl" / "dummy") で切り替える。未指定なら Linux は qvl、それ以外は dummy。
"""

import os
import platform
from dataclasses import dataclass
from enum import IntEnum
from typing import Optional, Protocol


class QvResult(IntEnum):
    OK = 0x00000000

    CONFIG_NEEDED = 0x0000A001
    OUT_OF_DATE = 0x0000A002
    OUT_OF_DATE_AND_CONFIG_NEEDED = 0x0000A003

    INVALID_SIGNATURE = 0x0000A004
    REVOKED = 0x0000A005
    UNSPECIFIED = 0x0000A006

    SW_HARDENING_NEEDED = 0x0000A007
    CONFIG_AND_SW_HARDENING_NEEDED = 0x0000A008

    TD_RELAUNCH_ADVISED = 0x0000A009
    TD_RELAUNCH_ADVISED_CONFIG_NEEDED = 0x0000A00A


@dataclass
class VerifierOutput:
    """quote 検証ライブラリの出力 (QVL の sgx_qv_verify_quote 相当)。"""
    wrapper_ret: int
    dcap_ret: int
    collateral_expiration_status: int
    quote_verification_result: int  # QvResult の値
    supplemental_data: Optional[bytes]


class Verifier(Protocol):
    # True のとき quote に本物の計測値が無い (ダミー) ので、計測値比較・Supplemental Data の検査を行えない
    is_dummy: bool

    def verify(self, quote: bytes) -> VerifierOutput:
        ...


class QvlVerifier:
    """Intel QVL (libqvlwrapper.so) で検証する。Linux 専用。"""
    is_dummy = False

    def verify(self, quote: bytes) -> VerifierOutput:
        # qvl_wrapper は import 時に libqvlwrapper.so を読むので、使うときだけ import する
        from qvl_wrapper import verify_quote

        out = verify_quote(quote)
        return VerifierOutput(
            wrapper_ret=out.wrapper_ret,
            dcap_ret=out.dcap_ret,
            collateral_expiration_status=out.collateral_expiration_status,
            quote_verification_result=out.quote_verification_result,
            supplemental_data=out.supplemental_data,
        )


class DummyVerifier:
    """ダミー quote 用。署名検証はせず、TCB status を OK として返す。"""
    is_dummy = True

    def verify(self, quote: bytes) -> VerifierOutput:
        return VerifierOutput(
            wrapper_ret=0,
            dcap_ret=0,
            collateral_expiration_status=0,
            quote_verification_result=QvResult.OK,
            supplemental_data=None,
        )


def default_verifier() -> Verifier:
    kind = os.environ.get("RP_VERIFIER")
    if kind is None:
        kind = "qvl" if platform.system() == "Linux" else "dummy"
    if kind == "qvl":
        return QvlVerifier()
    if kind == "dummy":
        return DummyVerifier()
    raise ValueError(f"unknown RP_VERIFIER: {kind!r} (expected 'qvl' or 'dummy')")
