"""Relying Party クライアント (post-handshake attestation)。

1 本の TLS 1.3 接続の上で:
  1. ハンドシェイク直後に cb (RFC 9266 tls-exporter) と相手証明書の SHA256(SPKI) を取得
  2. GET /attest で Evidence (quote / イベントログ) を受け取る
  3. appraise_evidence() (Verifier 役) で評価し、decide() (Relying Party 役) で
     quote がこの接続に結びついているかを判定
  4. True のときだけ、同じ接続で POST /add を送る

環境変数:
  RP_VERIFIER=qvl|dummy   quote の検証方法 (未指定なら Linux は qvl、それ以外は dummy)
"""

import argparse
import base64
import hashlib
import ipaddress
import json
import logging
import select
import socket
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlsplit

import h11
from cryptography.hazmat.primitives import serialization
from OpenSSL import SSL

from appraisal import (
    DEFAULT_REFERENCE_PATH,
    AttestationResult,
    Evidence,
    appraise_evidence,
    decide,
    load_reference,
)
from verifier import QvResult, Verifier, default_verifier

logger = logging.getLogger("rp_client")

DEFAULT_SETTINGS_PATH = Path("./settings.toml")
EXPORTER_LABEL = b"EXPORTER-Channel-Binding"
IO_TIMEOUT = 60.0


# ---------------------------------------------------------------------------
# settings.toml
# ---------------------------------------------------------------------------

def resolve_attester_address(settings_path: Path | str) -> tuple[str, int]:
    with open(settings_path, "rb") as f:
        settings = tomllib.load(f)
    url = urlsplit(settings["network"]["attester_url"])
    if url.scheme != "https" or not url.hostname:
        raise ValueError(f"attester_url must be https://host[:port]/, got {url.geturl()!r}")
    return url.hostname, url.port or 443


# ---------------------------------------------------------------------------
# TLS + HTTP/1.1 (keep-alive)
# ---------------------------------------------------------------------------

class HTTPError(Exception):
    pass


class AttestedConnection:
    """1 本の TLS 1.3 接続。HTTP は h11 で keep-alive にして、同じ接続で複数リクエストを送る。

    サーバー証明書は PKI では検証しない (VERIFY_NONE)。サーバーの正当性は、quote の REPORTDATA が
    この接続の cb と証明書の SPKI に結びついていることで確認する (decide())。
    """

    def __init__(self, host: str, port: int, timeout: float = IO_TIMEOUT):
        self.host, self.port, self.timeout = host, port, timeout

        ctx = SSL.Context(SSL.TLS_CLIENT_METHOD)
        ctx.set_min_proto_version(SSL.TLS1_3_VERSION)
        ctx.set_max_proto_version(SSL.TLS1_3_VERSION)
        ctx.set_verify(SSL.VERIFY_NONE)

        self.sock = socket.create_connection((host, port), timeout=timeout)
        # pyOpenSSL はソケットのタイムアウトを扱えないため、ノンブロッキングにして select で待つ
        self.sock.setblocking(False)
        self.tls = SSL.Connection(ctx, self.sock)
        if not _is_ip_address(host):
            self.tls.set_tlsext_host_name(host.encode("idna"))
        self.tls.set_connect_state()
        self._io(self.tls.do_handshake)

        version = self.tls.get_protocol_version_name()
        if version != "TLSv1.3":
            raise SSL.Error(f"negotiated {version}, TLS 1.3 required")

        # ハンドシェイク直後に、この接続に固有の値を取る
        self.channel_binding: bytes = self.tls.export_keying_material(EXPORTER_LABEL, 32)
        cert = self.tls.get_peer_certificate(as_cryptography=True)
        if cert is None:
            raise SSL.Error("server did not present a certificate")
        spki = cert.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        self.peer_spki_sha256: bytes = hashlib.sha256(spki).digest()

        self.http = h11.Connection(h11.CLIENT)
        self.requests_sent = 0

    # -- 低レベル I/O --------------------------------------------------------

    def _wait(self, readable: bool) -> None:
        r, w, _ = select.select([self.sock] if readable else [], [] if readable else [self.sock], [], self.timeout)
        if not (r or w):
            raise TimeoutError(f"no response from {self.host}:{self.port} within {self.timeout}s")

    def _io(self, fn, *args):
        while True:
            try:
                return fn(*args)
            except SSL.WantReadError:
                self._wait(readable=True)
            except SSL.WantWriteError:
                self._wait(readable=False)

    def _send_bytes(self, data: bytes) -> None:
        view = memoryview(data)
        while view:
            n = self._io(self.tls.send, bytes(view[:16384]))
            view = view[n:]

    def _recv_bytes(self) -> bytes:
        try:
            return self._io(self.tls.recv, 65536)
        except (SSL.ZeroReturnError, SSL.SysCallError):
            return b""  # 相手が接続を閉じた

    # -- HTTP ---------------------------------------------------------------

    def request(self, method: str, target: str, json_body: Any = None) -> tuple[int, bytes]:
        if self.http.our_state is not h11.IDLE:
            raise HTTPError(f"connection cannot be reused (state: {self.http.our_state})")

        body = b"" if json_body is None else json.dumps(json_body).encode()
        headers = [("Host", f"{self.host}:{self.port}")]
        if json_body is not None:
            headers += [("Content-Type", "application/json"), ("Content-Length", str(len(body)))]

        self._send_bytes(self.http.send(h11.Request(method=method, target=target, headers=headers)))
        if body:
            self._send_bytes(self.http.send(h11.Data(data=body)))
        self._send_bytes(self.http.send(h11.EndOfMessage()))
        self.requests_sent += 1

        # Content-Length (または chunked) に従ってレスポンスを最後まで読む。接続は閉じない
        status: Optional[int] = None
        resp_body = bytearray()
        while True:
            event = self.http.next_event()
            if event is h11.NEED_DATA:
                self.http.receive_data(self._recv_bytes())
            elif isinstance(event, h11.Response):
                status = event.status_code
            elif isinstance(event, h11.Data):
                resp_body += event.data
            elif isinstance(event, h11.EndOfMessage):
                break
            elif isinstance(event, h11.ConnectionClosed):
                raise HTTPError("server closed the connection before responding")

        assert status is not None
        # 次のリクエストを同じ接続で送れるようにする。サーバーが close を返した場合は再利用不可
        if self.http.our_state is h11.DONE and self.http.their_state is h11.DONE:
            self.http.start_next_cycle()
        return status, bytes(resp_body)

    def close(self) -> None:
        try:
            self.tls.shutdown()
        except SSL.Error:
            pass
        self.sock.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def _is_ip_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# アプリ通信
# ---------------------------------------------------------------------------

def fetch_evidence(conn: AttestedConnection) -> Evidence:
    status, body = conn.request("GET", "/attest")
    if status != 200:
        raise HTTPError(f"/attest returned {status}: {body[:200]!r}")
    data = json.loads(body)
    # data["spki_sha256"] は attester の自己申告なので使わない (SPKI は TLS 接続から取る)
    return Evidence(
        quote=bytes.fromhex(data["quote"]),
        event_log=base64.b64decode(data["event_log"]),
    )


def call_add_api(conn: AttestedConnection, a: int, b: int) -> int:
    """検証済みの接続で /add を呼ぶ。"""
    status, body = conn.request("POST", "/add", {"a": a, "b": b})
    if status != 200:
        raise HTTPError(f"/add returned {status}: {body[:200]!r}")
    return json.loads(body)["result"]


def print_result(result: AttestationResult) -> None:
    print("\n[Attestation Result]")
    if result.tcb_status is not None:
        try:
            name = QvResult(result.tcb_status).name
        except ValueError:
            name = "UNKNOWN"
        print(f"{'TCB status':<21}-> {name} ({result.tcb_status:#x})")
    td_report = result.claims.get("td_report", {})
    for key in ("mr_seam", "mrsigner_seam", "td_attributes", "xfam", "mr_td", "mr_config_id",
                "mr_owner", "mr_owner_config", "rtmr0", "rtmr1", "rtmr2", "rtmr3", "report_data"):
        if key in td_report:
            print(f"{key.upper():<21}-> {td_report[key].hex()}")
    if "is_debug" in result.claims:
        print(f"{'Debug mode':<21}-> {result.claims['is_debug']}")
    if "rtmr_replay" in result.claims:
        replay = result.claims["rtmr_replay"]
        if "event_log" in result.claims:
            replay += f" ({len(result.claims['event_log'])} events)"
        print(f"{'Event log replay':<21}-> {replay}")
    if "supplemental" in result.claims:
        print("\n[Supplemental Data]")
        for line in result.claims["supplemental"]:
            print(line)
    for w in result.warnings:
        print(f"WARNING: {w}")
    for r in result.reasons:
        print(f"REJECT: {r}")
    print(f"{'allowed':<21}-> {result.allowed}\n")


# ---------------------------------------------------------------------------
# セッション (/attest → 評価 → 判定 → /add) と main
# ---------------------------------------------------------------------------

@dataclass
class SessionOutcome:
    result: AttestationResult
    trusted: bool                 # decide() の結果
    add_result: Optional[int]     # trusted のときだけ /add を送り、その結果が入る
    channel_binding: bytes        # この接続の cb
    peer_spki_sha256: bytes       # この接続の相手証明書の SHA256(SPKI)


def run_session(host: str, port: int, verifier: Verifier, reference: dict[str, Any],
                a: int = 100, b: int = 200, verbose: bool = True) -> SessionOutcome:
    """1 本の TLS 接続で /attest → appraise_evidence() → decide() を行い、True のときだけ /add を送る。"""
    say = print if verbose else (lambda *_args, **_kw: None)

    with AttestedConnection(host, port) as conn:
        say(f"[tls] {conn.tls.get_protocol_version_name()}, cipher = {conn.tls.get_cipher_name()}")
        say(f"[tls] cb          = {conn.channel_binding.hex()}")
        say(f"[tls] spki_sha256 = {conn.peer_spki_sha256.hex()}")

        evidence = fetch_evidence(conn)
        say(f"[evidence] quote = {len(evidence.quote)} bytes, "
            f"event_log = {len(evidence.event_log)} bytes")

        result = appraise_evidence(evidence, verifier, reference)
        if verbose:
            print_result(result)

        outcome = SessionOutcome(result, False, None, conn.channel_binding, conn.peer_spki_sha256)

        # 理由は decide() がログ (WARNING) に出す
        if not decide(result, conn.channel_binding, conn.peer_spki_sha256):
            say("Attester is Untrusted. Not sending anything; closing the connection.")
            return outcome
        outcome.trusted = True
        say("Attester is Trusted and bound to this TLS connection.")

        # 検証した同じ接続でアプリ通信を続ける
        outcome.add_result = call_add_api(conn, a, b)
        say(f"Secure Add Result: {a} + {b} = {outcome.add_result}  "
            f"(request #{conn.requests_sent} on the same TLS connection)")
    return outcome


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--settings", default=DEFAULT_SETTINGS_PATH, help="settings.toml のパス")
    parser.add_argument("--reference", default=DEFAULT_REFERENCE_PATH, help="reference.toml のパス")
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")

    host, port = resolve_attester_address(args.settings)
    reference = load_reference(args.reference)
    verifier = default_verifier()
    print(f"[config] attester = {host}:{port}, verifier = {type(verifier).__name__}")

    outcome = run_session(host, port, verifier, reference)
    return 0 if outcome.trusted else 1


if __name__ == "__main__":
    sys.exit(main())
