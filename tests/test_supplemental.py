import copy
import ctypes
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "tests" / "data"
sys.path.insert(0, str(ROOT / "relying-party"))

from appraisal import (  # noqa: E402
    SUPPLEMENTAL_MIN_SIZE,
    Evidence,
    SupplementalData,
    appraise_evidence,
    check_supplemental,
    describe_supplemental,
    load_reference,
    parse_supplemental_data,
)
from qvl_errors import QUOTE3_ERRORS, quote3_error_name  # noqa: E402
from verifier import DummyVerifier, QvResult, VerifierOutput  # noqa: E402

with open(ROOT / "relying-party" / "reference_template.toml", "rb") as f:
    REFERENCE = tomllib.load(f)

# Intel DCAP 1.27 の sgx_qve_header.h (libsgx-headers 2.30.101.1) を x86_64 / arm64 の C コンパイラで
# コンパイルし、offsetof / sizeof で得た値 (sgx_ql_qv_supplemental_t)
DCAP_1_27_SIZE = 1136
DCAP_1_27_OFFSETS = {
    "version": (0, 4),
    "earliest_issue_date": (8, 8),
    "tcb_eval_ref_num": (48, 4),
    "root_key_id": (52, 48),
    "pck_ppid": (100, 16),
    "tcb_cpusvn": (116, 16),
    "tcb_pce_isvsvn": (132, 2),
    "pce_id": (134, 2),
    "tee_type": (136, 4),
    "sgx_type": (140, 1),
    "platform_instance_id": (141, 16),
    "dynamic_platform": (160, 4),
    "cached_keys": (164, 4),
    "smt_enabled": (168, 4),
    "sa_list": (172, 450),
    "qe_iden_earliest_issue_date": (624, 8),
    "qe_iden_tcb_eval_ref_num": (656, 4),
    "qe_iden_status": (660, 4),
    "platform_tcb_level_date_tag": (664, 8),
    "tcb_date_current": (672, 8),
    "tcb_status_current": (680, 4),
    "sa_list_current": (684, 450),
}


def supplemental_bytes(**fields) -> bytes:
    s = SupplementalData()
    s.version = 3 | (5 << 16)
    s.smt_enabled = 0
    for k, v in fields.items():
        setattr(s, k, v)
    return bytes(s)


class SupplementalLayoutTest(unittest.TestCase):
    def test_size_matches_dcap_1_27(self):
        self.assertEqual(ctypes.sizeof(SupplementalData), DCAP_1_27_SIZE)

    def test_offsets_match_dcap_1_27(self):
        for name, (offset, size) in DCAP_1_27_OFFSETS.items():
            with self.subTest(field=name):
                field = getattr(SupplementalData, name)
                self.assertEqual((field.offset, field.size), (offset, size))

    def test_long_sa_list_is_read_entirely(self):
        # 以前の定義 (320 バイト) では 320 文字目より後ろの SA が読まれず、許可リストとの照合から漏れていた
        sas = ",".join(f"INTEL-SA-{i:05d}" for i in range(25))  # 374 文字
        self.assertGreater(len(sas), 320)
        supp, _ = parse_supplemental_data(supplemental_bytes(sa_list=sas.encode()))
        policy = dict(REFERENCE["policy"], allowed_sa_list=sas.split(",")[:-1])  # 最後の 1 件だけ許可しない
        reasons = check_supplemental(supp, policy)
        self.assertEqual(len(reasons), 1, reasons)
        self.assertIn("INTEL-SA-00024", reasons[0])

    def test_older_shorter_supplemental_is_accepted(self):
        # minor_version 5 の追加フィールドが無い (DCAP 1.25 相当: 672 バイト)
        data = supplemental_bytes(tcb_eval_ref_num=20)[:672]
        supp, size = parse_supplemental_data(data)
        self.assertEqual(size, 672)
        self.assertEqual(supp.tcb_eval_ref_num, 20)
        lines = describe_supplemental(supp, size)
        self.assertTrue(any(line.startswith("platform_tcb_level_date_tag") for line in lines))
        self.assertFalse(any(line.startswith("tcb_status_current") for line in lines))

    def test_too_short_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "too small"):
            parse_supplemental_data(b"\x00" * (SUPPLEMENTAL_MIN_SIZE - 1))

    def test_tee_type_note(self):
        supp, size = parse_supplemental_data(supplemental_bytes())
        line = next(x for x in describe_supplemental(supp, size) if x.startswith("tee_type"))
        self.assertIn("not filled by QVL", line)

    def test_current_tcb_fields_displayed(self):
        supp, size = parse_supplemental_data(supplemental_bytes(
            tcb_status_current=QvResult.OUT_OF_DATE, sa_list_current=b"INTEL-SA-00001"))
        lines = describe_supplemental(supp, size)
        self.assertIn("tcb_status_current               -> OUT_OF_DATE", lines)
        self.assertIn("sa_list_current                  -> INTEL-SA-00001", lines)


class Quote3ErrorTest(unittest.TestCase):
    def test_names(self):
        self.assertEqual(quote3_error_name(0xE068), "SGX_QL_RESULT_INVALID_SIGNATURE")
        self.assertEqual(quote3_error_name(0x0000), "SGX_QL_SUCCESS")
        self.assertEqual(quote3_error_name(0xE001), "SGX_QL_ERROR_UNEXPECTED")
        self.assertEqual(quote3_error_name(0xE0FF), "UNKNOWN")
        self.assertEqual(len(QUOTE3_ERRORS), 90)

    def test_reject_reason_has_name(self):
        class FailingVerifier:
            is_dummy = True

            def verify(self, quote):
                return VerifierOutput(0, 0xE068, 0, QvResult.UNSPECIFIED, None)

        quote = (DATA / "quote_rd41_trimmed.bin").read_bytes()
        result = appraise_evidence(Evidence(quote, b""), FailingVerifier(), REFERENCE)
        self.assertFalse(result.allowed)
        self.assertIn("dcap_ret=0xe068 (SGX_QL_RESULT_INVALID_SIGNATURE)", result.reasons[0])


class ReferenceKeysTest(unittest.TestCase):
    def test_missing_policy_key_is_reason_not_keyerror(self):
        ref = copy.deepcopy(REFERENCE)
        del ref["policy"]["allow_out_of_date"]
        quote = (DATA / "quote_rd41_trimmed.bin").read_bytes()
        result = appraise_evidence(Evidence(quote, b""), DummyVerifier(), ref)
        self.assertFalse(result.allowed)
        self.assertIn("policy.allow_out_of_date", result.reasons[0])

    def test_load_reference_reports_missing_keys(self):
        text = (ROOT / "relying-party" / "reference_template.toml").read_text()
        text = text.replace("allow_smt_enabled = true\n", "").replace('rtmr3 = "', 'x = "')
        with tempfile.NamedTemporaryFile("w", suffix=".toml", delete=False) as f:
            f.write(text)
        try:
            with self.assertRaises(ValueError) as cm:
                load_reference(f.name)
            self.assertIn("policy.allow_smt_enabled", str(cm.exception))
            self.assertIn("measurements.rtmr3", str(cm.exception))
        finally:
            Path(f.name).unlink()


if __name__ == "__main__":
    unittest.main()
