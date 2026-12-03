"""Evidence の評価 (RATS の Verifier 役) と、受け入れ判定 (Relying Party 役)。

- appraise_evidence(): quote の署名・TCB 検証、計測値・ポリシーの照合を行い AttestationResult を返す。
  REPORTDATA は claim として取り出すだけで、TLS 接続とは比較しない。
- decide(): AttestationResult が許可状態で、かつ REPORTDATA が
  SHA512(cb || SHA256(SPKI)) と一致するときだけ True を返す (quote をこの TLS 接続に結びつける)。
"""

import ctypes
import datetime
import hashlib
import hmac
import logging
import tomllib
from dataclasses import dataclass, field
from enum import IntEnum
from pathlib import Path
from typing import Any, Optional

from quote_parse import extract_td_report
from verifier import QvResult, Verifier, VerifierOutput, default_verifier

logger = logging.getLogger(__name__)

DEFAULT_REFERENCE_PATH = Path("./reference.toml")

MEASUREMENT_KEYS = [
    # (reference.toml のキー, 表示名)
    ("mr_td", "MRTD"),
    ("mr_seam", "MRSEAM"),
    ("mrsigner_seam", "MRSIGNERSEAM"),
    ("rtmr0", "RTMR[0]"),
    ("rtmr1", "RTMR[1]"),
    ("rtmr2", "RTMR[2]"),
    ("rtmr3", "RTMR[3]"),
    ("mr_config_id", "MRCONFIGID"),
    ("mr_owner", "MROWNER"),
    ("mr_owner_config", "MROWNERCONFIG"),
]

POLICY_KEYS = [
    "allow_debug",
    "allow_collateral_expiration",
    "allow_configuration_needed",
    "allow_sw_hardening_needed",
    "allow_out_of_date",
    "allow_td_relaunch_advised",
    "allow_smt_enabled",
    "required_tcb_eval_ds_num",
    "allowed_sa_list",
]

# TCB status ごとに、許可に必要な [policy] の項目。
# 複合ステータスは、含まれる項目がすべて true のときだけ許可する。
# ここに無いステータス (INVALID_SIGNATURE / REVOKED / UNSPECIFIED / 未知の値) は常に不許可。
TCB_STATUS_POLICY: dict[QvResult, tuple[str, ...]] = {
    QvResult.OK: (),
    QvResult.CONFIG_NEEDED: ("allow_configuration_needed",),
    QvResult.OUT_OF_DATE: ("allow_out_of_date",),
    QvResult.OUT_OF_DATE_AND_CONFIG_NEEDED: ("allow_out_of_date", "allow_configuration_needed"),
    QvResult.SW_HARDENING_NEEDED: ("allow_sw_hardening_needed",),
    QvResult.CONFIG_AND_SW_HARDENING_NEEDED: ("allow_configuration_needed", "allow_sw_hardening_needed"),
    QvResult.TD_RELAUNCH_ADVISED: ("allow_td_relaunch_advised",),
    QvResult.TD_RELAUNCH_ADVISED_CONFIG_NEEDED: ("allow_td_relaunch_advised", "allow_configuration_needed"),
}


# ---------------------------------------------------------------------------
# データ型
# ---------------------------------------------------------------------------

@dataclass
class Evidence:
    """/attest で受け取ったもの。"""
    quote: bytes
    event_log: bytes  # CCEL (バイナリ)
    ima_log: str


@dataclass
class AttestationResult:
    allowed: bool
    tcb_status: Optional[int]
    reasons: list[str] = field(default_factory=list)   # 不許可の理由
    warnings: list[str] = field(default_factory=list)  # 許可判定には影響しない注意
    claims: dict[str, Any] = field(default_factory=dict)

    @property
    def report_data(self) -> Optional[bytes]:
        return self.claims.get("report_data")


# ---------------------------------------------------------------------------
# reference.toml
# ---------------------------------------------------------------------------

def load_reference(path: Path | str = DEFAULT_REFERENCE_PATH) -> dict[str, Any]:
    with open(path, "rb") as f:
        ref = tomllib.load(f)
    missing = [k for k in POLICY_KEYS if k not in ref.get("policy", {})]
    missing += [f"measurements.{k}" for k, _ in MEASUREMENT_KEYS if k not in ref.get("measurements", {})]
    if missing:
        raise ValueError(f"{path}: missing keys: {', '.join(missing)}")
    return ref


# ---------------------------------------------------------------------------
# Supplemental Data (QVL)
# ---------------------------------------------------------------------------

ROOT_KEY_ID_SIZE = 48
PLATFORM_INSTANCE_ID_SIZE = 16
MAX_SA_LIST_SIZE = 320


class PckCertFlag(IntEnum):
    FALSE = 0
    TRUE = 1
    UNDEFINED = 2


class SupplementalData(ctypes.Structure):
    _fields_ = [
        ("version", ctypes.c_int32),
        ("earliest_issue_date", ctypes.c_int64),
        ("latest_issue_date", ctypes.c_int64),
        ("earliest_expiration_date", ctypes.c_int64),
        ("tcb_level_date_tag", ctypes.c_int64),
        ("pck_crl_num", ctypes.c_uint32),
        ("root_ca_crl_num", ctypes.c_uint32),
        ("tcb_eval_ref_num", ctypes.c_uint32),
        ("root_key_id", ctypes.c_uint8 * ROOT_KEY_ID_SIZE),
        ("pck_ppid", ctypes.c_uint8 * 16),
        ("tcb_cpusvn", ctypes.c_uint8 * 16),
        ("tcb_pce_isvsvn", ctypes.c_uint16),
        ("pce_id", ctypes.c_uint16),
        ("tee_type", ctypes.c_uint32),
        ("sgx_type", ctypes.c_uint8),
        ("platform_instance_id", ctypes.c_uint8 * PLATFORM_INSTANCE_ID_SIZE),

        ("dynamic_platform", ctypes.c_uint32),
        ("cached_keys", ctypes.c_uint32),
        ("smt_enabled", ctypes.c_uint32),

        ("sa_list", ctypes.c_char * MAX_SA_LIST_SIZE),
        ("qe_iden_earliest_issue_date", ctypes.c_int64),
        ("qe_iden_latest_issue_date", ctypes.c_int64),
        ("qe_iden_earliest_expiration_date", ctypes.c_int64),
        ("qe_iden_tcb_level_date_tag", ctypes.c_int64),
        ("qe_iden_tcb_eval_ref_num", ctypes.c_uint32),
        ("qe_iden_status", ctypes.c_uint32),
    ]


def parse_supplemental_data(supp_bytes: bytes) -> SupplementalData:
    if len(supp_bytes) < ctypes.sizeof(SupplementalData):
        raise ValueError("Supplemental Data size is too small.")
    return SupplementalData.from_buffer_copy(supp_bytes)


def fmt_time(t: int) -> str:
    if t == 0:
        return "N/A"
    return datetime.datetime.fromtimestamp(t, tz=datetime.timezone.utc).isoformat()


def parse_sa_list(sa_bytes: bytes) -> list[str]:
    s = sa_bytes.split(b"\x00", 1)[0].decode("ascii", errors="ignore").strip()
    if not s:
        return []
    return [item.strip() for item in s.split(",") if item.strip()]


def describe_supplemental(supp: SupplementalData) -> list[str]:
    def flag(v: int) -> str:
        try:
            return PckCertFlag(v).name
        except ValueError:
            return f"UNKNOWN ({v})"

    def status(v: int) -> str:
        try:
            return QvResult(v).name
        except ValueError:
            return f"UNKNOWN ({v:#x})"

    major = supp.version & 0xFFFF
    minor = (supp.version >> 16) & 0xFFFF
    sa = parse_sa_list(supp.sa_list)
    rows = [
        ("version", f"{major}.{minor}"),
        ("earliest_issue_date", fmt_time(supp.earliest_issue_date)),
        ("latest_issue_date", fmt_time(supp.latest_issue_date)),
        ("earliest_expiration_date", fmt_time(supp.earliest_expiration_date)),
        ("tcb_level_date_tag", fmt_time(supp.tcb_level_date_tag)),
        ("pck_crl_num", supp.pck_crl_num),
        ("root_ca_crl_num", supp.root_ca_crl_num),
        ("tcb_eval_ref_num", supp.tcb_eval_ref_num),
        ("root_key_id", bytes(supp.root_key_id).hex()),
        ("pck_ppid", bytes(supp.pck_ppid).hex()),
        ("tcb_cpusvn", bytes(supp.tcb_cpusvn).hex()),
        ("tcb_pce_isvsvn", supp.tcb_pce_isvsvn),
        ("pce_id", supp.pce_id),
        ("tee_type", hex(supp.tee_type)),
        ("sgx_type", supp.sgx_type),
        ("platform_instance_id", bytes(supp.platform_instance_id).hex()),
        ("dynamic_platform", flag(supp.dynamic_platform)),
        ("cached_keys", flag(supp.cached_keys)),
        ("smt_enabled", flag(supp.smt_enabled)),
        ("sa_list", ", ".join(sa) if sa else "(empty)"),
        ("qe_iden_earliest_issue_date", fmt_time(supp.qe_iden_earliest_issue_date)),
        ("qe_iden_latest_issue_date", fmt_time(supp.qe_iden_latest_issue_date)),
        ("qe_iden_earliest_expiration_date", fmt_time(supp.qe_iden_earliest_expiration_date)),
        ("qe_iden_tcb_level_date_tag", fmt_time(supp.qe_iden_tcb_level_date_tag)),
        ("qe_iden_tcb_eval_ref_num", supp.qe_iden_tcb_eval_ref_num),
        ("qe_iden_status", status(supp.qe_iden_status)),
    ]
    return [f"{k:<33}-> {v}" for k, v in rows]


# ---------------------------------------------------------------------------
# 個々の判定
# ---------------------------------------------------------------------------

def check_tcb_status(status: int, policy: dict[str, Any]) -> Optional[str]:
    """TCB status が [policy] で許可されていれば None、されていなければ理由を返す。"""
    try:
        qv = QvResult(status)
    except ValueError:
        return f"unknown TCB status {status:#x}"

    required = TCB_STATUS_POLICY.get(qv)
    if required is None:
        return f"TCB status {qv.name} is never accepted"

    denied = [k for k in required if not policy[k]]
    if denied:
        return f"TCB status {qv.name} is disallowed by policy ({', '.join(k + '=false' for k in denied)})"
    return None


def check_measurements(td_report: dict[str, bytes], measurements: dict[str, str]) -> list[str]:
    """[measurements] と照合し、不一致の理由のリストを返す ("none" の項目はスキップ)。"""
    reasons = []
    for key, name in MEASUREMENT_KEYS:
        ref_val = measurements[key]
        if ref_val == "none":
            logger.info("%s skipped (reference is none).", name)
            continue
        try:
            expected = bytes.fromhex(ref_val)
        except ValueError:
            reasons.append(f"invalid reference value for {key}: {ref_val!r}")
            continue
        actual = td_report[key]
        if actual != expected:
            reasons.append(
                f"measurement mismatch: {name}\n"
                f"  expected: {expected.hex()}\n"
                f"  actual  : {actual.hex()}"
            )
        else:
            logger.info("%s matched.", name)
    return reasons


def check_supplemental(supp: SupplementalData, policy: dict[str, Any]) -> list[str]:
    reasons = []

    if supp.smt_enabled == PckCertFlag.TRUE:
        if not policy["allow_smt_enabled"]:
            reasons.append("SMT is enabled, disallowed by policy")
    elif supp.smt_enabled != PckCertFlag.FALSE:
        reasons.append(f"unknown SMT status flag: {supp.smt_enabled}")

    if supp.tcb_eval_ref_num < policy["required_tcb_eval_ds_num"]:
        reasons.append(
            f"insufficient TCB Evaluation Dataset Number: {supp.tcb_eval_ref_num} "
            f"(required >= {policy['required_tcb_eval_ds_num']})"
        )

    disallowed = set(parse_sa_list(supp.sa_list)) - set(policy["allowed_sa_list"])
    if disallowed:
        reasons.append("disallowed Security Advisories: " + ", ".join(sorted(disallowed)))

    return reasons


def recompute_rtmrs(event_log: bytes, ima_log: str) -> Optional[dict[str, bytes]]:
    """イベントログ (CCEL) と IMA ログから RTMR[0..3] を再計算する。

    TODO(ステップ4): CCEL を解析して各イベントを再生 (RTMR = SHA384(RTMR || digest)) し、
    {"rtmr0": ..., "rtmr3": ...} を返す。返した値と quote の RTMR を比較することでログの真正性を確認する。
    未実装の間は None を返し、ログの真正性は確認されない。
    """
    return None


# ---------------------------------------------------------------------------
# Verifier 役
# ---------------------------------------------------------------------------

def appraise_evidence(
    evidence: Evidence,
    verifier: Optional[Verifier] = None,
    reference: Optional[dict[str, Any]] = None,
    *,
    check_measurements_enabled: Optional[bool] = None,
    require_supplemental: Optional[bool] = None,
) -> AttestationResult:
    """Evidence を評価する。REPORTDATA は claim に入れるだけで、TLS 接続とは比較しない (decide() の仕事)。

    check_measurements_enabled / require_supplemental は、未指定なら Verifier がダミーのとき False。
    ダミー quote には本物の計測値も Supplemental Data も無いため。
    """
    if verifier is None:
        verifier = default_verifier()
    if reference is None:
        reference = load_reference()
    if check_measurements_enabled is None:
        check_measurements_enabled = not verifier.is_dummy
    if require_supplemental is None:
        require_supplemental = not verifier.is_dummy

    policy = reference["policy"]
    result = AttestationResult(allowed=False, tcb_status=None)

    # quote の構造と claim
    try:
        td_report = extract_td_report(evidence.quote)
    except ValueError as e:
        result.reasons.append(f"malformed quote: {e}")
        return result
    result.claims["report_data"] = td_report["report_data"]
    result.claims["td_report"] = td_report

    # 署名・TCB の検証
    try:
        out: VerifierOutput = verifier.verify(evidence.quote)
    except Exception as e:
        result.reasons.append(f"quote verification failed: {e!r}")
        return result
    if out.wrapper_ret != 0 or out.dcap_ret != 0:
        result.reasons.append(
            f"quote verification failed: wrapper_ret={out.wrapper_ret:#x}, dcap_ret={out.dcap_ret:#x}"
        )
        return result
    result.tcb_status = out.quote_verification_result

    reason = check_tcb_status(out.quote_verification_result, policy)
    if reason:
        result.reasons.append(reason)

    # 計測値
    if check_measurements_enabled:
        result.reasons += check_measurements(td_report, reference["measurements"])
    else:
        result.warnings.append("measurement comparison skipped (dummy verifier)")

    # Debug モード
    is_debug = bool(int.from_bytes(td_report["td_attributes"], "little") & 0x1)
    result.claims["is_debug"] = is_debug
    if is_debug and not policy["allow_debug"]:
        result.reasons.append("TD is in Debug mode, disallowed by policy")

    # collateral の期限
    result.claims["collateral_expiration_status"] = out.collateral_expiration_status
    if out.collateral_expiration_status > 0:
        if policy["allow_collateral_expiration"]:
            result.warnings.append("collateral has expired (allowed by policy)")
        else:
            result.reasons.append("collateral has expired, disallowed by policy")

    # Supplemental Data
    if out.supplemental_data is not None:
        try:
            supp = parse_supplemental_data(out.supplemental_data)
        except ValueError as e:
            result.reasons.append(str(e))
        else:
            result.claims["supplemental"] = describe_supplemental(supp)
            result.reasons += check_supplemental(supp, policy)
    elif require_supplemental:
        result.reasons.append("cannot obtain Supplemental Data")
    else:
        result.warnings.append("Supplemental Data checks skipped (dummy verifier)")

    # RTMR の再計算 (ログの真正性)
    replayed = recompute_rtmrs(evidence.event_log, evidence.ima_log)
    if replayed is None:
        result.claims["rtmr_replay"] = "not_implemented"
        result.warnings.append("RTMR replay not implemented: event log / IMA log are NOT authenticated")
    else:
        result.claims["rtmr_replay"] = "done"
        for key, name in MEASUREMENT_KEYS:
            if key in replayed and replayed[key] != td_report[key]:
                result.reasons.append(f"{name} does not match the value replayed from the logs")

    result.allowed = not result.reasons
    return result


# ---------------------------------------------------------------------------
# Relying Party 役
# ---------------------------------------------------------------------------

def expected_report_data(cb: bytes, spki_sha256: bytes) -> bytes:
    return hashlib.sha512(cb + spki_sha256).digest()


def decide_with_reason(result: AttestationResult, cb: bytes, spki_sha256: bytes) -> tuple[bool, str]:
    if not result.allowed:
        return False, "attestation result is not allowed: " + "; ".join(result.reasons)
    if len(cb) != 32:
        return False, f"channel binding must be 32 bytes, got {len(cb)}"
    if len(spki_sha256) != 32:
        return False, f"SPKI hash must be 32 bytes, got {len(spki_sha256)}"
    report_data = result.report_data
    if report_data is None or len(report_data) != 64:
        return False, "attestation result has no 64-byte REPORTDATA"
    if not hmac.compare_digest(report_data, expected_report_data(cb, spki_sha256)):
        return False, "REPORTDATA does not match SHA512(cb || SHA256(SPKI)) of this TLS connection"
    return True, "attestation result allowed and bound to this TLS connection"


def decide(result: AttestationResult, cb: bytes, spki_sha256: bytes) -> bool:
    """result が許可状態で、REPORTDATA がこの TLS 接続 (cb, SPKI) に結びついていれば True。"""
    ok, reason = decide_with_reason(result, cb, spki_sha256)
    (logger.info if ok else logger.warning)("decide: %s -> %s", ok, reason)
    return ok
