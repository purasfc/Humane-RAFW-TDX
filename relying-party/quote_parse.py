"""TDX quote (v4) から REPORTDATA を取り出す。

quote v4 の配置:
    offset   0..48   : ヘッダ (version uint16 LE @0, att_key_type uint16 LE @2, tee_type uint32 LE @4, ...)
    offset  48..632  : TD report body (584 バイト)。REPORTDATA は body 内 offset 520..584
    offset 632..636  : 署名データ長 (uint32 LE)
    offset 636..     : 署名データ

GCP の tdx_att_get_quote() は本来の quote の後ろをゼロ埋めしたバッファを返すため、
末尾からではなく固定 offset で読む。
"""

import struct

QUOTE_VERSION_V4 = 4
TEE_TYPE_TDX = 0x81

HEADER_SIZE = 48
TD_REPORT_BODY_SIZE = 584
SIG_DATA_LEN_SIZE = 4

REPORT_DATA_OFFSET = HEADER_SIZE + 520  # 568
REPORT_DATA_SIZE = 64
SIG_DATA_LEN_OFFSET = HEADER_SIZE + TD_REPORT_BODY_SIZE  # 632
MIN_QUOTE_SIZE = SIG_DATA_LEN_OFFSET + SIG_DATA_LEN_SIZE  # 636


# TD report body (TDX 1.0, 584 バイト) 内の各フィールド: name -> (body 内 offset, サイズ)
TD_REPORT_FIELDS: dict[str, tuple[int, int]] = {
    "tee_tcb_svn": (0, 16),
    "mr_seam": (16, 48),
    "mrsigner_seam": (64, 48),
    "seam_attributes": (112, 8),
    "td_attributes": (120, 8),
    "xfam": (128, 8),
    "mr_td": (136, 48),
    "mr_config_id": (184, 48),
    "mr_owner": (232, 48),
    "mr_owner_config": (280, 48),
    "rtmr0": (328, 48),
    "rtmr1": (376, 48),
    "rtmr2": (424, 48),
    "rtmr3": (472, 48),
    "report_data": (520, 64),
}


def extract_report_data(quote: bytes) -> bytes:
    """quote v4 を検証し、REPORTDATA (64 バイト) を返す。不正な quote なら ValueError。"""
    validate_quote_v4(quote)
    return bytes(quote[REPORT_DATA_OFFSET:REPORT_DATA_OFFSET + REPORT_DATA_SIZE])


def extract_td_report(quote: bytes) -> dict[str, bytes]:
    """quote v4 を検証し、TD report body の各フィールドを name -> bytes で返す。"""
    validate_quote_v4(quote)
    return {
        name: bytes(quote[HEADER_SIZE + off:HEADER_SIZE + off + size])
        for name, (off, size) in TD_REPORT_FIELDS.items()
    }


def validate_quote_v4(quote: bytes) -> None:
    """quote v4 (TDX) の長さ・version・TEE type・署名データ長を検証する。不正なら ValueError。"""
    if len(quote) < MIN_QUOTE_SIZE:
        raise ValueError(f"quote too short: {len(quote)} < {MIN_QUOTE_SIZE}")

    (version,) = struct.unpack_from("<H", quote, 0)
    if version != QUOTE_VERSION_V4:
        raise ValueError(f"unsupported quote version: {version} (expected {QUOTE_VERSION_V4})")

    (tee_type,) = struct.unpack_from("<I", quote, 4)
    if tee_type != TEE_TYPE_TDX:
        raise ValueError(f"unexpected TEE type: {tee_type:#x} (expected {TEE_TYPE_TDX:#x})")

    (sig_len,) = struct.unpack_from("<I", quote, SIG_DATA_LEN_OFFSET)
    actual_len = MIN_QUOTE_SIZE + sig_len
    if actual_len > len(quote):
        raise ValueError(f"quote truncated: signature data needs {actual_len} bytes, got {len(quote)}")
