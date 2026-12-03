"""TLS を終端して中継する攻撃用プロキシ (テスト・実機確認用)。

    RP ──TLS 1.3 (プロキシの自己署名証明書)──▶ relay_proxy ──TLS 1.3──▶ attester
            cb_rp                                                cb_att

RP は証明書をチェーン検証しないので、この構成でも TLS 自体は成立する。
RP 側の接続と attester 側の接続は別の TLS セッションなので cb_rp != cb_att となり、
attester が REPORTDATA に入れる SHA512(cb_att || SPKI_att) は、RP が期待する
SHA512(cb_rp || SPKI_proxy) と一致しない。これを RP の decide() が検出できるかを確かめる。

モード:
  passthrough  中身を変えずに中継する
  tamper       /attest レスポンスの quote の REPORTDATA (offset 568..632) を別の値に書き換える
  forge        REPORTDATA を SHA512(cb_rp || SHA256(SPKI_proxy)) に書き換える
               (攻撃者が正しい値を作れる場合。quote の署名は壊れるので、防げるのは QVL の署名検証だけ)

使い方 (単体):
  python relay_proxy.py --listen 0.0.0.0:9443 --upstream 127.0.0.1:8000 --mode passthrough
"""

import argparse
import datetime
import hashlib
import logging
import re
import select
import socket
import threading
from dataclasses import dataclass, field
from typing import Optional

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from OpenSSL import SSL

logger = logging.getLogger("relay_proxy")

EXPORTER_LABEL = b"EXPORTER-Channel-Binding"
MODES = ("passthrough", "tamper", "forge")

# quote v4 の REPORTDATA 位置 (バイト)。JSON の quote は hex なので文字位置は 2 倍
REPORT_DATA_OFFSET = 568
REPORT_DATA_SIZE = 64
QUOTE_FIELD_RE = re.compile(rb'"quote"\s*:\s*"')


def _make_self_signed() -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "relay-proxy")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    return key, cert


def _spki_sha256(cert: x509.Certificate) -> bytes:
    spki = cert.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return hashlib.sha256(spki).digest()


@dataclass
class RelayedConnection:
    """1 本の RP 接続について、プロキシが見たもの。"""
    conn_id: int
    cb_rp: bytes = b""
    cb_attester: bytes = b""
    requests: list[tuple[str, str]] = field(default_factory=list)  # RP から届いたリクエスト (method, target)
    responses: int = 0  # attester から RP へ中継したレスポンスの数
    rewritten: bool = False  # /attest レスポンスの REPORTDATA を書き換えたか
    closed: threading.Event = field(default_factory=threading.Event)


class RelayProxy:
    def __init__(self, upstream: tuple[str, int], mode: str = "passthrough",
                 listen: tuple[str, int] = ("127.0.0.1", 0)):
        if mode not in MODES:
            raise ValueError(f"unknown mode {mode!r} (expected one of {MODES})")
        self.upstream, self.mode = upstream, mode

        key, cert = _make_self_signed()
        self.spki_sha256 = _spki_sha256(cert)
        self._server_ctx = SSL.Context(SSL.TLS_SERVER_METHOD)
        self._server_ctx.set_min_proto_version(SSL.TLS1_3_VERSION)
        self._server_ctx.use_certificate(cert)
        self._server_ctx.use_privatekey(key)
        self._client_ctx = SSL.Context(SSL.TLS_CLIENT_METHOD)
        self._client_ctx.set_min_proto_version(SSL.TLS1_3_VERSION)
        self._client_ctx.set_verify(SSL.VERIFY_NONE)

        self._listener = socket.create_server(listen)
        self.address: tuple[str, int] = self._listener.getsockname()[:2]
        self.connections: list[RelayedConnection] = []
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    # -- ライフサイクル --------------------------------------------------------

    def start(self) -> "RelayProxy":
        self._thread = threading.Thread(target=self._accept_loop, name="relay-accept", daemon=True)
        self._thread.start()
        logger.info("listening on %s:%d -> %s:%d (mode=%s)", *self.address, *self.upstream, self.mode)
        return self

    def stop(self) -> None:
        self._stop.set()
        self._listener.close()
        if self._thread:
            self._thread.join(timeout=5)

    def serve_forever(self) -> None:
        self.start()
        try:
            self._thread.join()
        except KeyboardInterrupt:
            self.stop()

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                sock, _ = self._listener.accept()
            except OSError:
                return
            record = RelayedConnection(conn_id=len(self.connections) + 1)
            self.connections.append(record)
            threading.Thread(target=self._relay, args=(sock, record), daemon=True).start()

    # -- 中継 -----------------------------------------------------------------

    def _relay(self, down_sock: socket.socket, rec: RelayedConnection) -> None:
        down = up = None
        up_sock: Optional[socket.socket] = None
        try:
            # RP 側: プロキシの自己署名証明書で TLS を終端
            down = SSL.Connection(self._server_ctx, down_sock)
            down.set_accept_state()
            down.do_handshake()
            rec.cb_rp = down.export_keying_material(EXPORTER_LABEL, 32)

            # attester 側: 別の TLS セッション
            up_sock = socket.create_connection(self.upstream)
            up = SSL.Connection(self._client_ctx, up_sock)
            up.set_connect_state()
            up.do_handshake()
            rec.cb_attester = up.export_keying_material(EXPORTER_LABEL, 32)
            logger.info("conn=%d cb_rp=%s cb_attester=%s", rec.conn_id, rec.cb_rp.hex()[:16], rec.cb_attester.hex()[:16])

            down_sock.setblocking(False)
            up_sock.setblocking(False)
            self._pump(down, down_sock, up, up_sock, rec)
        except (SSL.Error, OSError) as e:
            logger.info("conn=%d ended: %r", rec.conn_id, e)
        finally:
            for c, s in ((down, down_sock), (up, up_sock)):
                if c is not None:
                    try:
                        c.shutdown()
                    except (SSL.Error, OSError):
                        pass
                if s is not None:
                    s.close()
            logger.info("conn=%d closed; requests from RP: %s", rec.conn_id, rec.requests)
            rec.closed.set()

    def _pump(self, down: SSL.Connection, down_sock: socket.socket,
              up: SSL.Connection, up_sock: socket.socket, rec: RelayedConnection) -> None:
        req_buf = bytearray()   # RP -> attester (リクエスト行を記録するため)
        resp_buf = bytearray()  # attester -> RP (レスポンス単位で書き換えるため溜める)

        while not self._stop.is_set():
            readable, _, _ = select.select([down_sock, up_sock], [], [], 0.5)
            for s in readable:
                if s is down_sock:
                    data = _recv_all(down)
                    if data is None:
                        return  # RP が閉じた
                    req_buf += data
                    self._record_requests(req_buf, rec)
                    _send_all(up, up_sock, data)
                else:
                    data = _recv_all(up)
                    if data is None:
                        return  # attester が閉じた
                    resp_buf += data
                    while (resp := _take_http_message(resp_buf)) is not None:
                        _send_all(down, down_sock, self._maybe_rewrite(resp, rec))

    def _record_requests(self, buf: bytearray, rec: RelayedConnection) -> None:
        while (msg := _take_http_message(buf)) is not None:
            method, target = msg.split(b"\r\n", 1)[0].decode(errors="replace").split(" ")[:2]
            rec.requests.append((method, target))
            n = len(rec.requests)
            if n == 1:
                logger.info("conn=%d RP request #%d: %s %s", rec.conn_id, n, method, target)
            else:
                # /attest の後に RP から来たもの = 検証を通ったと RP が判断して送ってきたアプリ通信
                logger.warning("conn=%d RP sent request #%d AFTER attestation: %s %s\n%s",
                               rec.conn_id, n, method, target, msg.decode(errors="replace"))

    def _maybe_rewrite(self, resp: bytes, rec: RelayedConnection) -> bytes:
        # HTTP/1.1 は要求の順に応答が返るので、n 番目の応答は n 番目の要求に対応する
        idx = rec.responses
        rec.responses += 1
        is_attest = idx < len(rec.requests) and rec.requests[idx][1] == "/attest"
        # 書き換えるのは /attest へのレスポンスだけ
        if self.mode == "passthrough" or not is_attest:
            return resp

        m = QUOTE_FIELD_RE.search(resp)
        if m is None:
            logger.warning("conn=%d no quote field in /attest response; not rewritten", rec.conn_id)
            return resp
        start = m.end() + REPORT_DATA_OFFSET * 2
        end = start + REPORT_DATA_SIZE * 2
        original = bytes.fromhex(resp[start:end].decode())

        if self.mode == "tamper":
            new = bytes(b ^ 0xFF for b in original)
        else:  # forge
            new = hashlib.sha512(rec.cb_rp + self.spki_sha256).digest()

        rec.rewritten = True
        logger.info("conn=%d %s REPORTDATA %s... -> %s...", rec.conn_id, self.mode,
                    original.hex()[:16], new.hex()[:16])
        # 同じ長さの hex で置き換えるので Content-Length は変わらない
        return resp[:start] + new.hex().encode() + resp[end:]


# ---------------------------------------------------------------------------
# HTTP/1.1 メッセージの切り出し (Content-Length のみ対応。テスト対象の attester はこれで足りる)
# ---------------------------------------------------------------------------

def _take_http_message(buf: bytearray) -> Optional[bytes]:
    head_end = buf.find(b"\r\n\r\n")
    if head_end < 0:
        return None
    head = bytes(buf[:head_end]).decode("latin-1")
    length = 0
    for line in head.split("\r\n")[1:]:
        name, _, value = line.partition(":")
        if name.strip().lower() == "content-length":
            length = int(value.strip())
        elif name.strip().lower() == "transfer-encoding":
            raise ValueError("chunked transfer encoding is not supported by relay_proxy")
    total = head_end + 4 + length
    if len(buf) < total:
        return None
    msg = bytes(buf[:total])
    del buf[:total]
    return msg


# ---------------------------------------------------------------------------
# ノンブロッキング TLS I/O
# ---------------------------------------------------------------------------

def _recv_all(conn: SSL.Connection) -> Optional[bytes]:
    """読めるだけ読む。相手が閉じていれば None。"""
    out = bytearray()
    while True:
        try:
            chunk = conn.recv(65536)
        except SSL.WantReadError:
            return bytes(out)
        except (SSL.ZeroReturnError, SSL.SysCallError):
            return bytes(out) if out else None
        if not chunk:
            return bytes(out) if out else None
        out += chunk


def _send_all(conn: SSL.Connection, sock: socket.socket, data: bytes) -> None:
    view = memoryview(data)
    while view:
        try:
            n = conn.send(bytes(view[:16384]))
            view = view[n:]
        except SSL.WantWriteError:
            select.select([], [sock], [], 5)
        except SSL.WantReadError:
            select.select([sock], [], [], 5)


def _hostport(s: str) -> tuple[str, int]:
    host, _, port = s.rpartition(":")
    return host, int(port)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--listen", default="127.0.0.1:9443", help="RP から受ける host:port")
    parser.add_argument("--upstream", required=True, help="attester の host:port")
    parser.add_argument("--mode", choices=MODES, default="passthrough")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    RelayProxy(_hostport(args.upstream), args.mode, _hostport(args.listen)).serve_forever()
