"""テスト用のダミー TDX quote を、本物の quote v4 と同じ配置で作る。

    ヘッダ 48 バイト   : version=4, att_key_type=2, tee_type=0x81, 残りゼロ
    TD report body 584 : 先頭 520 バイト (識別用の固定文字列 + ゼロ), 続く 64 バイトに REPORTDATA
    署名データ長 4     : 0
    合計 636 バイト
"""

import struct

DUMMY_MARKER = b"Dummy TDX quote data"


def build_dummy_quote(report_data: bytes) -> bytes:
    if len(report_data) != 64:
        raise ValueError(f"report_data must be 64 bytes, got {len(report_data)}")

    header = struct.pack("<HHI", 4, 2, 0x81).ljust(48, b"\x00")
    body = DUMMY_MARKER.ljust(520, b"\x00") + report_data
    sig_len = struct.pack("<I", 0)

    quote = header + body + sig_len
    assert len(quote) == 636
    return quote
