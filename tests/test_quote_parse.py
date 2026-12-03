import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "tests" / "data"
sys.path.insert(0, str(ROOT / "relying-party"))
sys.path.insert(0, str(ROOT / "attester"))

from quote_parse import extract_report_data  # noqa: E402
from dummy_quote import build_dummy_quote  # noqa: E402

RD41 = b"\x41" * 64


class RealQuoteTest(unittest.TestCase):
    def test_padded_quote(self):
        quote = (DATA / "quote_rd41.bin").read_bytes()
        self.assertEqual(len(quote), 8000)
        self.assertEqual(extract_report_data(quote), RD41)

    def test_trimmed_quote(self):
        quote = (DATA / "quote_rd41_trimmed.bin").read_bytes()
        self.assertEqual(len(quote), 4935)
        self.assertEqual(extract_report_data(quote), RD41)


class DummyQuoteTest(unittest.TestCase):
    def test_roundtrip(self):
        report_data = bytes(range(64))
        quote = build_dummy_quote(report_data)
        self.assertEqual(len(quote), 636)
        self.assertEqual(extract_report_data(quote), report_data)


class InvalidQuoteTest(unittest.TestCase):
    def setUp(self):
        self.quote = bytearray((DATA / "quote_rd41_trimmed.bin").read_bytes())

    def test_wrong_version(self):
        struct.pack_into("<H", self.quote, 0, 5)
        with self.assertRaises(ValueError):
            extract_report_data(bytes(self.quote))

    def test_wrong_tee_type(self):
        struct.pack_into("<I", self.quote, 4, 0x00)
        with self.assertRaises(ValueError):
            extract_report_data(bytes(self.quote))

    def test_too_short(self):
        with self.assertRaises(ValueError):
            extract_report_data(bytes(self.quote[:635]))

    def test_truncated_signature(self):
        # 署名データ長が示す長さより短い quote
        with self.assertRaises(ValueError):
            extract_report_data(bytes(self.quote[:4934]))


if __name__ == "__main__":
    unittest.main()
