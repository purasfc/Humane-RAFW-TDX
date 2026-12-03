import copy
import hashlib
import os
import sys
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "tests" / "data"
sys.path.insert(0, str(ROOT / "relying-party"))
sys.path.insert(0, str(ROOT / "attester"))

from appraisal import (  # noqa: E402
    AttestationResult,
    Evidence,
    appraise_evidence,
    check_tcb_status,
    decide,
    expected_report_data,
)
from dummy_quote import build_dummy_quote  # noqa: E402
from verifier import DummyVerifier, QvResult, VerifierOutput  # noqa: E402

RD41 = b"\x41" * 64

with open(ROOT / "relying-party" / "reference_template.toml", "rb") as f:
    REFERENCE = tomllib.load(f)


class StatusVerifier:
    """指定した TCB status を返す Verifier (テスト用)。"""
    is_dummy = True

    def __init__(self, status: int):
        self.status = status

    def verify(self, quote: bytes) -> VerifierOutput:
        return VerifierOutput(0, 0, 0, self.status, None)


def evidence_of(quote: bytes) -> Evidence:
    return Evidence(quote=quote, event_log=b"", ima_log="")


def reference_with(**policy) -> dict:
    ref = copy.deepcopy(REFERENCE)
    ref["policy"].update(policy)
    return ref


class DecideTest(unittest.TestCase):
    def setUp(self):
        self.cb = os.urandom(32)
        self.spki_sha256 = hashlib.sha256(b"server SPKI").digest()
        quote = build_dummy_quote(expected_report_data(self.cb, self.spki_sha256))
        self.result = appraise_evidence(evidence_of(quote), DummyVerifier(), REFERENCE)
        self.assertTrue(self.result.allowed, self.result.reasons)

    def test_correct_binding(self):
        self.assertTrue(decide(self.result, self.cb, self.spki_sha256))

    def test_different_cb(self):
        # 中継プロキシ: RP と proxy の TLS 接続の cb は、attester 側の接続の cb と異なる
        other_cb = os.urandom(32)
        self.assertFalse(decide(self.result, other_cb, self.spki_sha256))

    def test_different_spki(self):
        self.assertFalse(decide(self.result, self.cb, hashlib.sha256(b"proxy SPKI").digest()))

    def test_tampered_report_data(self):
        tampered = bytearray(self.result.report_data)
        tampered[0] ^= 0x01
        self.result.claims["report_data"] = bytes(tampered)
        self.assertFalse(decide(self.result, self.cb, self.spki_sha256))

    def test_disallowed_tcb_status(self):
        quote = build_dummy_quote(expected_report_data(self.cb, self.spki_sha256))
        result = appraise_evidence(
            evidence_of(quote), StatusVerifier(QvResult.OUT_OF_DATE), reference_with(allow_out_of_date=False)
        )
        self.assertFalse(result.allowed)
        self.assertFalse(decide(result, self.cb, self.spki_sha256))

    def test_result_without_report_data(self):
        result = AttestationResult(allowed=True, tcb_status=QvResult.OK)
        self.assertFalse(decide(result, self.cb, self.spki_sha256))


class AppraiseEvidenceTest(unittest.TestCase):
    def test_real_quotes_report_data_claim(self):
        for name in ("quote_rd41.bin", "quote_rd41_trimmed.bin"):
            with self.subTest(name=name):
                quote = (DATA / name).read_bytes()
                result = appraise_evidence(evidence_of(quote), DummyVerifier(), REFERENCE)
                self.assertTrue(result.allowed, result.reasons)
                self.assertEqual(result.report_data, RD41)

    def test_disallowed_status_from_verifier(self):
        quote = (DATA / "quote_rd41_trimmed.bin").read_bytes()
        result = appraise_evidence(
            evidence_of(quote), StatusVerifier(QvResult.OUT_OF_DATE), reference_with(allow_out_of_date=False)
        )
        self.assertFalse(result.allowed)
        self.assertEqual(result.tcb_status, QvResult.OUT_OF_DATE)
        # REPORTDATA の claim は不許可でも取り出される
        self.assertEqual(result.report_data, RD41)

    def test_never_accepted_statuses(self):
        quote = (DATA / "quote_rd41_trimmed.bin").read_bytes()
        all_allowed = reference_with(**{k: True for k, v in REFERENCE["policy"].items() if isinstance(v, bool)})
        for status in (QvResult.INVALID_SIGNATURE, QvResult.REVOKED, QvResult.UNSPECIFIED, 0xDEAD):
            with self.subTest(status=status):
                result = appraise_evidence(evidence_of(quote), StatusVerifier(status), all_allowed)
                self.assertFalse(result.allowed)

    def test_verifier_failure_is_rejected(self):
        class FailingVerifier:
            is_dummy = True

            def verify(self, quote):
                return VerifierOutput(wrapper_ret=1, dcap_ret=0xE011, collateral_expiration_status=0,
                                      quote_verification_result=QvResult.OK, supplemental_data=None)

        quote = (DATA / "quote_rd41_trimmed.bin").read_bytes()
        result = appraise_evidence(evidence_of(quote), FailingVerifier(), REFERENCE)
        self.assertFalse(result.allowed)

    def test_malformed_quote(self):
        result = appraise_evidence(evidence_of(b"\x00" * 100), DummyVerifier(), REFERENCE)
        self.assertFalse(result.allowed)
        self.assertIsNone(result.report_data)

    def test_measurements_compared_when_enabled(self):
        # テンプレートの計測値はプレースホルダなので、比較を有効にすると不許可になる
        quote = (DATA / "quote_rd41_trimmed.bin").read_bytes()
        result = appraise_evidence(evidence_of(quote), DummyVerifier(), REFERENCE, check_measurements_enabled=True)
        self.assertFalse(result.allowed)


class TcbStatusPolicyTest(unittest.TestCase):
    def policy(self, **overrides):
        return reference_with(**overrides)["policy"]

    def test_composite_requires_both(self):
        status = QvResult.OUT_OF_DATE_AND_CONFIG_NEEDED
        self.assertIsNotNone(check_tcb_status(status, self.policy(allow_out_of_date=True, allow_configuration_needed=False)))
        self.assertIsNotNone(check_tcb_status(status, self.policy(allow_out_of_date=False, allow_configuration_needed=True)))
        self.assertIsNone(check_tcb_status(status, self.policy(allow_out_of_date=True, allow_configuration_needed=True)))

    def test_ok_always_allowed(self):
        self.assertIsNone(check_tcb_status(QvResult.OK, self.policy()))


if __name__ == "__main__":
    unittest.main()
