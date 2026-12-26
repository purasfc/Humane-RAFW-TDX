"""TD イベントログ (CCEL) の解析と RTMR の再計算。

CCEL は TCG PC Client の crypto-agile 形式:
    先頭イベント (旧形式, SHA1 固定長):
        MrIndex u32 | EventType u32 (=EV_NO_ACTION) | Digest[20] | EventSize u32 | Event ("Spec ID Event03")
    以降 (TCG_PCR_EVENT2):
        MrIndex u32 | EventType u32 | DigestCount u32 | {AlgId u16, Digest[n]} * DigestCount
        | EventSize u32 | Event[EventSize]

MrIndex は 1..4 が RTMR[0..3] (0 は MRTD)。EV_NO_ACTION のイベントは extend しない。

/sys/firmware/acpi/tables/data/CCEL はログ領域 (ACPI CCEL テーブルの LAML) 全体で、
最後のイベントの後ろは 0xFF で埋められている (GCP の TDX VM で確認)。
そのため「残りがすべて 0xFF になった位置」をログの終わりとする。

attester から届くデータは信用しないので、長さはすべて検査し、不正なら ValueError を投げる。
"""

import hashlib
import struct
from dataclasses import dataclass

SHA384_ALG_ID = 0x000C
SHA384_SIZE = 48
EV_NO_ACTION = 0x00000003
SPEC_ID_SIGNATURE = b"Spec ID Event03\x00"

RTMR_KEYS = ("rtmr0", "rtmr1", "rtmr2", "rtmr3")
# MrIndex -> RTMR のキー
MR_INDEX_TO_RTMR = {i + 1: key for i, key in enumerate(RTMR_KEYS)}

_LEGACY_HEADER_SIZE = 32  # MrIndex + EventType + SHA1 Digest[20] + EventSize
_PADDING_BYTE = 0xFF


@dataclass(frozen=True)
class CcEvent:
    offset: int        # ccel 内の位置 (エラー表示・デバッグ用)
    mr_index: int
    event_type: int
    digest: bytes      # SHA384
    data: bytes        # イベントの中身。digest の対象とは限らないので、内容は検証されない


class _Reader:
    def __init__(self, data: bytes, offset: int):
        self.data, self.offset = data, offset

    def take(self, n: int, what: str) -> bytes:
        if n < 0 or self.offset + n > len(self.data):
            raise ValueError(f"event log truncated at {self.offset:#x} while reading {what}")
        b = self.data[self.offset:self.offset + n]
        self.offset += n
        return b

    def u16(self, what: str) -> int:
        return struct.unpack("<H", self.take(2, what))[0]

    def u32(self, what: str) -> int:
        return struct.unpack("<I", self.take(4, what))[0]


def _parse_spec_id(data: bytes) -> tuple[dict[int, int], int]:
    """先頭イベントを読み、(AlgId -> digest 長, 次のイベントの offset) を返す。"""
    r = _Reader(data, 0)
    r.u32("first event MrIndex")
    event_type = r.u32("first event type")
    if event_type != EV_NO_ACTION:
        raise ValueError(f"first event must be EV_NO_ACTION, got {event_type:#x}")
    r.take(20, "first event digest")
    event = r.take(r.u32("first event size"), "Spec ID event")

    if not event.startswith(SPEC_ID_SIGNATURE):
        raise ValueError("first event is not a 'Spec ID Event03' (not a crypto-agile log)")
    e = _Reader(event, len(SPEC_ID_SIGNATURE))
    e.take(8, "Spec ID header")  # platformClass u32, specVersionMinor/Major, errata, uintnSize
    num_algs = e.u32("numberOfAlgorithms")
    if num_algs == 0:
        raise ValueError("Spec ID event lists no algorithms")
    sizes: dict[int, int] = {}
    for _ in range(num_algs):
        alg_id = e.u16("algorithmId")
        sizes[alg_id] = e.u16("digestSize")
    e.take(e.take(1, "vendorInfoSize")[0], "vendorInfo")

    if sizes.get(SHA384_ALG_ID) != SHA384_SIZE:
        raise ValueError("event log has no SHA384 digests")
    assert r.offset == _LEGACY_HEADER_SIZE + len(event)
    return sizes, r.offset


def parse_ccel(data: bytes) -> list[CcEvent]:
    """CCEL を解析し、先頭の Spec ID イベントを除いたイベントのリストを返す。不正なら ValueError。"""
    sizes, offset = _parse_spec_id(data)
    events: list[CcEvent] = []

    # 末尾の 0xFF を除いた位置。最後のイベント自体が 0xFF で終わっていても、
    # イベントは全体 (data) から読むので切れない。end より前に残ったデータは必ずイベントとして読む
    end = len(data.rstrip(bytes([_PADDING_BYTE])))
    while offset < end:
        r = _Reader(data, offset)
        mr_index = r.u32("MrIndex")
        event_type = r.u32("EventType")
        count = r.u32("DigestCount")
        if count > len(sizes):
            raise ValueError(f"event at {offset:#x}: DigestCount {count} exceeds {len(sizes)} algorithms")

        digest = None
        for _ in range(count):
            alg_id = r.u16("AlgId")
            if alg_id not in sizes:
                raise ValueError(f"event at {offset:#x}: unknown algorithm {alg_id:#06x}")
            d = r.take(sizes[alg_id], "digest")
            if alg_id == SHA384_ALG_ID:
                if digest is not None:
                    raise ValueError(f"event at {offset:#x}: duplicate SHA384 digest")
                digest = d
        if digest is None:
            raise ValueError(f"event at {offset:#x}: no SHA384 digest")

        event_data = r.take(r.u32("EventSize"), "event data")

        if event_type != EV_NO_ACTION and mr_index not in MR_INDEX_TO_RTMR:
            raise ValueError(f"event at {offset:#x}: cannot extend MrIndex {mr_index}")

        events.append(CcEvent(offset, mr_index, event_type, digest, event_data))
        offset = r.offset

    return events


def replay_rtmrs(events: list[CcEvent]) -> dict[str, bytes]:
    """イベントを順に extend し (RTMR = SHA384(RTMR || digest))、RTMR[0..3] を返す。"""
    rtmrs = {key: bytes(SHA384_SIZE) for key in RTMR_KEYS}
    for ev in events:
        if ev.event_type == EV_NO_ACTION:
            continue
        key = MR_INDEX_TO_RTMR[ev.mr_index]
        rtmrs[key] = hashlib.sha384(rtmrs[key] + ev.digest).digest()
    return rtmrs
