import hashlib
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GCP = ROOT / "tests" / "data" / "gcp"
sys.path.insert(0, str(ROOT / "relying-party"))
sys.path.insert(0, str(ROOT / "attester"))

from appraisal import Evidence, appraise_evidence, check_event_log  # noqa: E402
from dummy_quote import build_dummy_quote  # noqa: E402
from event_log import EV_NO_ACTION, parse_ccel, replay_rtmrs  # noqa: E402
from log_source import build_empty_ccel  # noqa: E402
from quote_parse import extract_td_report  # noqa: E402
from verifier import QvResult, VerifierOutput  # noqa: E402

import tomllib  # noqa: E402

with open(ROOT / "relying-party" / "reference_template.toml", "rb") as f:
    REFERENCE = tomllib.load(f)

EV_IPL = 0x0D


def pcr_event2(mr_index: int, event_type: int, digest: bytes, data: bytes = b"") -> bytes:
    return (struct.pack("<III", mr_index, event_type, 1) + struct.pack("<H", 0x000C) + digest
            + struct.pack("<I", len(data)) + data)


def ccel_of(*events: bytes, padding: int = 32) -> bytes:
    return build_empty_ccel(padding=0) + b"".join(events) + b"\xff" * padding


def extend(*digests: bytes) -> bytes:
    v = bytes(48)
    for d in digests:
        v = hashlib.sha384(v + d).digest()
    return v


class OkVerifier:
    """本物の quote 扱い (is_dummy=False) で、TCB status OK を返す Verifier (テスト用)。"""
    is_dummy = False

    def verify(self, quote: bytes) -> VerifierOutput:
        return VerifierOutput(0, 0, 0, QvResult.OK, None)


def flip(data: bytes, offset: int) -> bytes:
    b = bytearray(data)
    b[offset] ^= 0x01
    return bytes(b)


@unittest.skipUnless((GCP / "ccel.bin").exists(), "GCP sample data not found")
class GcpCcelTest(unittest.TestCase):
    """GCP の TDX VM で同じ起動中に取った CCEL と quote。"""

    @classmethod
    def setUpClass(cls):
        cls.ccel = (GCP / "ccel.bin").read_bytes()
        cls.quote = (GCP / "quote.bin").read_bytes()
        cls.td_report = extract_td_report(cls.quote)
        cls.events = parse_ccel(cls.ccel)

    def test_layout(self):
        self.assertEqual(len(self.ccel), 0x40000)  # LAML = ログ領域全体
        self.assertEqual(len(self.events), 111)
        last = self.events[-1]
        end = last.offset + 4 * 3 + 2 + 48 + 4 + len(last.data)
        self.assertEqual(end, 0xA953)
        self.assertEqual(self.ccel[end:], b"\xff" * (len(self.ccel) - end))

    def test_replay_matches_quote(self):
        replayed = replay_rtmrs(self.events)
        for key in ("rtmr0", "rtmr1", "rtmr2", "rtmr3"):
            self.assertEqual(replayed[key], self.td_report[key], key)

    def test_no_action_events_have_mr_index_0(self):
        no_action = [e for e in self.events if e.event_type == EV_NO_ACTION]
        self.assertEqual(len(no_action), 2)
        self.assertTrue(all(e.mr_index == 0 for e in no_action))

    def test_appraise_accepts(self):
        result = appraise_evidence(
            Evidence(self.quote, self.ccel), OkVerifier(), REFERENCE,
            check_measurements_enabled=False, require_supplemental=False,
        )
        self.assertTrue(result.allowed, result.reasons)
        self.assertEqual(result.claims["rtmr_replay"], "matched")
        self.assertEqual(len(result.claims["event_log"]), 111)

    def _event(self, mr_index: int, nth: int = 0):
        return [e for e in self.events if e.mr_index == mr_index and e.event_type != EV_NO_ACTION][nth]

    def test_tampered_digest_is_rejected(self):
        for mr_index, name in ((1, "RTMR[0]"), (2, "RTMR[1]"), (3, "RTMR[2]")):
            ev = self._event(mr_index)
            digest_offset = ev.offset + 4 * 3 + 2
            reasons, _ = check_event_log(flip(self.ccel, digest_offset), self.td_report)
            self.assertEqual(len(reasons), 1, name)
            self.assertIn(name, reasons[0])

    def test_removed_event_is_rejected(self):
        ev = self._event(3, nth=5)
        size = 4 * 3 + 2 + 48 + 4 + len(ev.data)
        ccel = self.ccel[:ev.offset] + self.ccel[ev.offset + size:] + b"\xff" * size
        reasons, _ = check_event_log(ccel, self.td_report)
        self.assertTrue(any("RTMR[2]" in r for r in reasons), reasons)

    def test_event_data_is_not_covered(self):
        # 照合するのは digest と順序だけ。イベントの中身 (data) を書き換えても検出されない
        ev = self._event(3)
        data_offset = ev.offset + 4 * 3 + 2 + 48 + 4
        reasons, _ = check_event_log(flip(self.ccel, data_offset), self.td_report)
        self.assertEqual(reasons, [])

    def test_garbage_after_events_is_rejected(self):
        ccel = flip(self.ccel, 0xA953 + 100)
        reasons, _ = check_event_log(ccel, self.td_report)
        self.assertEqual(len(reasons), 1)
        self.assertIn("malformed event log", reasons[0])

    def test_truncated_is_rejected(self):
        reasons, _ = check_event_log(self.ccel[:0xA953 - 10], self.td_report)
        self.assertIn("malformed event log", reasons[0])


class SyntheticCcelTest(unittest.TestCase):
    def test_empty_ccel(self):
        self.assertEqual(parse_ccel(build_empty_ccel()), [])
        self.assertEqual(replay_rtmrs([]), {k: bytes(48) for k in ("rtmr0", "rtmr1", "rtmr2", "rtmr3")})

    def test_replay(self):
        d1, d2, d3 = (hashlib.sha384(bytes([i])).digest() for i in range(3))
        events = parse_ccel(ccel_of(pcr_event2(1, EV_IPL, d1), pcr_event2(3, EV_IPL, d2),
                                    pcr_event2(1, EV_IPL, d3)))
        replayed = replay_rtmrs(events)
        self.assertEqual(replayed["rtmr0"], extend(d1, d3))
        self.assertEqual(replayed["rtmr2"], extend(d2))
        self.assertEqual(replayed["rtmr1"], bytes(48))

    def test_no_action_is_not_extended(self):
        d = hashlib.sha384(b"x").digest()
        events = parse_ccel(ccel_of(pcr_event2(0, EV_NO_ACTION, bytes(48), b"SP800-155"),
                                    pcr_event2(1, EV_NO_ACTION, d)))
        self.assertEqual(len(events), 2)
        self.assertEqual(replay_rtmrs(events)["rtmr0"], bytes(48))

    def test_order_matters(self):
        d1, d2 = hashlib.sha384(b"a").digest(), hashlib.sha384(b"b").digest()
        a = replay_rtmrs(parse_ccel(ccel_of(pcr_event2(1, EV_IPL, d1), pcr_event2(1, EV_IPL, d2))))
        b = replay_rtmrs(parse_ccel(ccel_of(pcr_event2(1, EV_IPL, d2), pcr_event2(1, EV_IPL, d1))))
        self.assertNotEqual(a["rtmr0"], b["rtmr0"])

    def test_last_event_ending_with_ff(self):
        d = b"\xff" * 48
        events = parse_ccel(ccel_of(pcr_event2(1, EV_IPL, d)))
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].digest, d)

    def test_no_padding(self):
        self.assertEqual(len(parse_ccel(ccel_of(pcr_event2(1, EV_IPL, bytes(48)), padding=0))), 1)

    def test_extending_mrtd_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "MrIndex 0"):
            parse_ccel(ccel_of(pcr_event2(0, EV_IPL, bytes(48))))

    def test_mr_index_out_of_range_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "MrIndex 5"):
            parse_ccel(ccel_of(pcr_event2(5, EV_IPL, bytes(48))))

    def test_unknown_algorithm_is_rejected(self):
        ev = struct.pack("<III", 1, EV_IPL, 1) + struct.pack("<H", 0x000B) + bytes(32) + struct.pack("<I", 0)
        with self.assertRaisesRegex(ValueError, "unknown algorithm"):
            parse_ccel(ccel_of(ev))

    def test_huge_event_size_is_rejected(self):
        ev = struct.pack("<III", 1, EV_IPL, 1) + struct.pack("<H", 0x000C) + bytes(48) + struct.pack("<I", 2**31)
        with self.assertRaisesRegex(ValueError, "truncated"):
            parse_ccel(ccel_of(ev, padding=0))

    def test_not_a_crypto_agile_log(self):
        with self.assertRaises(ValueError):
            parse_ccel(b"Dummy TD event log data")
        with self.assertRaises(ValueError):
            parse_ccel(b"")

    def test_no_sha384_is_rejected(self):
        sha256_only = bytearray(build_empty_ccel(padding=0))
        sha256_only[32 + 28:32 + 32] = struct.pack("<HH", 0x000B, 32)
        with self.assertRaisesRegex(ValueError, "SHA384"):
            parse_ccel(bytes(sha256_only))

    def test_dummy_log_matches_dummy_quote(self):
        quote = build_dummy_quote(bytes(64))
        reasons, events = check_event_log(build_empty_ccel(), extract_td_report(quote))
        self.assertEqual((reasons, events), ([], []))


if __name__ == "__main__":
    unittest.main()
