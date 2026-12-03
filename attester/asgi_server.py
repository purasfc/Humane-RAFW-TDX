"""pyOpenSSL (memory BIO) + h11 による TLS 終端と、最小限の ASGI (HTTP/1.1) サーバー。

ハンドシェイク直後に cb (RFC 9266 tls-exporter) とサーバー証明書の SHA256(SPKI) を取り出し、
scope["extensions"]["attestation"] でアプリに渡す。
"""

import asyncio
import hashlib
import itertools
import logging
from typing import Any
from urllib.parse import unquote

import h11
from cryptography.hazmat.primitives import serialization
from OpenSSL import SSL

EXPORTER_LABEL = b"EXPORTER-Channel-Binding"
DEFAULT_MAX_BODY_SIZE = 1024 * 1024  # 1 MiB
logger = logging.getLogger("attester.asgi")


def make_server_context(certs_path: str, key_path: str) -> SSL.Context:
    ctx = SSL.Context(SSL.TLS_SERVER_METHOD)
    ctx.set_min_proto_version(SSL.TLS1_3_VERSION)
    ctx.use_certificate_chain_file(certs_path)
    ctx.use_privatekey_file(key_path)
    ctx.check_privatekey()

    ctx.set_options(SSL.OP_NO_TICKET)
    ctx.set_options(SSL.OP_NO_COMPRESSION)

    return ctx


def split_target(target: bytes) -> tuple[str, bytes, bytes]:
    """リクエストターゲットを (path, raw_path, query_string) に分ける。

    path はパーセントデコード済みの str (UTF-8 として解釈)、raw_path は query を除いた元のバイト列。
    h11 はターゲットを ASCII の可視文字に限っているので ascii でデコードできる。
    """
    raw_path, _, query_string = target.partition(b"?")
    return unquote(raw_path.decode("ascii")), raw_path, query_string


def content_length(request: h11.Request) -> int | None:
    for name, value in request.headers:
        if name == b"content-length":
            return int(value)  # h11 が形式を検証済み
    return None


def simple_response(status: int, body: bytes, close: bool) -> list[h11.Event]:
    headers = [("Content-Type", "text/plain; charset=utf-8"), ("Content-Length", str(len(body)))]
    if close:
        headers.append(("Connection", "close"))
    return [h11.Response(status_code=status, headers=headers), h11.Data(data=body), h11.EndOfMessage()]

def spki_sha256_of_local_cert(ssl_conn: SSL.Connection) -> bytes:
    """この TLS 接続でサーバーが提示した証明書の SHA256(SPKI DER) を返す。"""
    cert = ssl_conn.get_certificate(as_cryptography=True)
    if cert is None:
        raise SSL.Error("no local certificate on TLS connection")
    spki = cert.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(spki).digest()

class TLSTerminal:
    def __init__(self, ssl_conn: SSL.Connection, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        self.ssl_conn = ssl_conn
        self.reader = reader
        self.writer = writer

    async def _flush_outgoing(self) -> None:
        while True:
            try:
                data = self.ssl_conn.bio_read(4096)
                self.writer.write(data)
            except SSL.WantReadError:
                break
        await self.writer.drain()

    async def _feed_incoming(self, timeout: float | None) -> None:
        # timeout 秒以内に何も届かなければ asyncio.TimeoutError を送出する
        data = await asyncio.wait_for(self.reader.read(4096), timeout=timeout)
        if not data:
            raise ConnectionError("Connection closed by peer.")
        self.ssl_conn.bio_write(data)

    async def handshake(self, timeout: float = 5.0):
        while True:
            try:
                self.ssl_conn.do_handshake()
                break
            except SSL.WantReadError:
                await self._flush_outgoing()
                await self._feed_incoming(timeout)
        await self._flush_outgoing()

    async def send(self, data: bytes):
        sent = 0
        while sent < len(data):
            sent += self.ssl_conn.send(data[sent:])
            await self._flush_outgoing()

    async def receive(self, timeout: float | None = 5.0) -> bytes:
        while True:
            try:
                return self.ssl_conn.recv(4096)
            except SSL.WantReadError:
                await self._flush_outgoing()
                await self._feed_incoming(timeout)
            except (SSL.ZeroReturnError, SSL.SysCallError):
                # ZeroReturnError: 相手が close_notify を送って TLS を閉じた
                # SysCallError: close_notify なしで TCP が切断された
                raise ConnectionError("Connection closed by peer.")

    async def close(self) -> None:
        self.ssl_conn.shutdown()
        await self._flush_outgoing()
        self.writer.close()
        await self.writer.wait_closed()


class ConnectionHandler:
    def __init__(self,
                 app,
                 ssl_ctx: SSL.Context,
                 handshake_timeout: float = 5.0,
                 keep_alive_timeout: float = 60.0,
                 request_timeout: float = 5.0,
                 max_body_size: int = DEFAULT_MAX_BODY_SIZE,
                 ):
        self.app = app
        self.ssl_context = ssl_ctx
        # TLS ハンドシェイク完了までの待ち時間
        self.handshake_timeout = handshake_timeout
        # 前のレスポンス送信後、次のリクエストが来るまでのアイドル待ち時間。
        # RP は /attest の後に quote を検証 (QVL は collateral 取得を含む) してから
        # 同じ接続で次のリクエストを送るので、その時間より長くしておく
        self.keep_alive_timeout = keep_alive_timeout
        # リクエストの途中（ヘッダ/ボディ受信中）でデータが途切れた場合の待ち時間
        self.request_timeout = request_timeout
        # リクエストボディの上限 (バイト)。超えたら 413 を返して接続を閉じる
        self.max_body_size = max_body_size
        self._conn_ids = itertools.count(1)

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        # 接続ごとに TLS / h11 / ASGI の状態を新しく作る
        conn_id = next(self._conn_ids)
        ssl_conn = SSL.Connection(self.ssl_context, None)
        ssl_conn.set_accept_state()
        tls_terminal = TLSTerminal(ssl_conn, reader, writer)
        conn = h11.Connection(h11.SERVER)
        asgi = ASGI(self.app, conn, tls_terminal, writer, conn_id)
        peer = writer.get_extra_info("peername")
        logger.info("conn=%d accepted from %s", conn_id, peer)

        request: h11.Request | None = None
        body = bytearray()
        request_count = 0
        try:
            await tls_terminal.handshake(self.handshake_timeout)
            try:
                cb = ssl_conn.export_keying_material(EXPORTER_LABEL, 32)
            except SSL.Error:
                return
            if not cb or len(cb) != 32:
                return
            # TLS 層で実際に使った証明書から SPKI ハッシュを取る
            spki_sha256 = spki_sha256_of_local_cert(ssl_conn)
            attestation = {"channel_binding": cb, "spki_sha256": spki_sha256}
            logger.info("conn=%d TLS handshake done (%s), cb=%s",
                        conn_id, ssl_conn.get_protocol_version_name(), cb.hex())
            while True:
                event = conn.next_event()

                if isinstance(event, h11.Request):
                    request = event
                    logger.debug("conn=%d request headers: %s", conn_id, request.headers)
                    # Content-Length が上限を超えていれば、ボディを読む前に断る
                    length = content_length(request)
                    if length is not None and length > self.max_body_size:
                        await self._reject_too_large(conn, tls_terminal, conn_id, request, length)
                        break
                elif isinstance(event, h11.Data):
                    body += event.data
                    # Content-Length の無い (chunked の) ボディは、溜まった量で判定する
                    if len(body) > self.max_body_size:
                        await self._reject_too_large(conn, tls_terminal, conn_id, request, len(body))
                        break
                elif isinstance(event, h11.ConnectionClosed):
                    break
                elif event is h11.PAUSED:
                    # レスポンスが完了する前に次のリクエストが届いた等。
                    # 下の start_next_cycle() で通常は解消されるので、ここに来たら閉じる
                    break
                elif event is h11.NEED_DATA:
                    # リクエスト間のアイドル中か、リクエスト受信中かでタイムアウトを切り替える
                    idle = conn.their_state is h11.IDLE
                    timeout = self.keep_alive_timeout if idle else self.request_timeout
                    try:
                        data = await tls_terminal.receive(timeout)
                    except asyncio.TimeoutError:
                        logger.info("conn=%d %s timeout", conn_id, "keep-alive" if idle else "request")
                        break
                    except ConnectionError:
                        data = b""  # h11 に EOF を通知
                    conn.receive_data(data)
                elif isinstance(event, h11.EndOfMessage):
                    if request is None:
                        return
                    request_count += 1
                    logger.info("conn=%d request #%d: %s %s", conn_id, request_count,
                                request.method.decode(), request.target.decode())
                    if not await asgi.run(request, bytes(body), attestation):
                        break  # レスポンスの途中でアプリが失敗した。続きを送れないので閉じる

                    # 双方のメッセージが完了していれば次のリクエストを待つ (keep-alive)。
                    # Connection: close 指定や HTTP/1.0 の場合は h11 が MUST_CLOSE にするので閉じる
                    if conn.our_state is h11.DONE and conn.their_state is h11.DONE:
                        conn.start_next_cycle()
                        request = None
                        body = bytearray()
                        continue
                    break
        except h11.RemoteProtocolError as e:
            logger.warning("conn=%d protocol error: %s", conn_id, e)
        except asyncio.TimeoutError:
            logger.warning("conn=%d handshake timeout", conn_id)
        except (SSL.Error, ConnectionError) as e:
            logger.warning("conn=%d connection error: %r", conn_id, e)
        finally:
            try:
                await tls_terminal.close()
            except (SSL.Error, ConnectionError, OSError):
                writer.close()
            logger.info("conn=%d closed after %d request(s)", conn_id, request_count)

    async def _reject_too_large(self, conn: h11.Connection, tls_terminal: "TLSTerminal",
                                conn_id: int, request: h11.Request | None, size: int) -> None:
        target = request.target.decode() if request is not None else "?"
        logger.warning("conn=%d request body too large (%d > %d bytes): %s; responding 413 and closing",
                       conn_id, size, self.max_body_size, target)
        for event in simple_response(413, b"Payload Too Large", close=True):
            await tls_terminal.send(conn.send(event))


class ASGI:
    def __init__(self, app, connection: h11.Connection, tls_terminal: TLSTerminal,
                 writer: asyncio.StreamWriter, conn_id: int = 0):
        self.app = app
        self.connection = connection
        self.tls_terminal = tls_terminal
        self.writer = writer
        self.conn_id = conn_id

    async def run(self, request: h11.Request, body: bytes, attestation: dict[str, bytes]) -> bool:
        """1 リクエストをアプリに渡す。接続を続けて使えるなら True、閉じるべきなら False を返す。

        アプリが例外を投げた場合、レスポンス開始前なら 500 を返し (接続は続けられる)、
        開始後なら続きを送れないので False を返す。どちらも例外はここで止め、詳細はログにだけ出す。
        """
        path, raw_path, query_string = split_target(request.target)
        self.scope = {
            "type": "http",
            "asgi": {"version": "3.0", "spec_version": "2.3"},
            "http_version": request.http_version.decode(),
            "method": request.method.decode(),
            "scheme": "https",
            "path": path,
            "raw_path": raw_path,
            "query_string": query_string,
            "root_path": "",
            "headers": [(k, v) for k, v in request.headers],
            "client": self.writer.get_extra_info("peername"),
            "server": self.writer.get_extra_info("sockname"),
            "extensions": {"attestation": dict(attestation)},
        }
        self.messages: list[dict[str, Any]] = [
            {"type": "http.request", "body": body, "more_body": False}
        ]
        self.response_started = False

        try:
            await self.app(self.scope, self.receive, self.send)
        except Exception:
            logger.exception("conn=%d exception in ASGI application (%s %s)",
                             self.conn_id, self.scope["method"], self.scope["path"])
            if self.response_started:
                return False
            try:
                for event in simple_response(500, b"Internal Server Error", close=False):
                    await self.tls_terminal.send(self.connection.send(event))
            except h11.LocalProtocolError:
                return False
        return True

    async def send(self, message: dict[str, Any]):
        logger.debug("conn=%d sending message: %s", self.conn_id, message)
        if message["type"] == "http.response.start":
            status_code = message["status"]
            headers = [(k, v) for k, v in message.get("headers", [])]
            response = h11.Response(status_code=status_code, headers=headers)
            self.response_started = True
            await self.tls_terminal.send(self.connection.send(response))
        elif message["type"] == "http.response.body":
            body = message.get("body", b"")
            await self.tls_terminal.send(self.connection.send(h11.Data(data=body)))
            if not message.get("more_body", False):
                await self.tls_terminal.send(self.connection.send(h11.EndOfMessage()))

    async def receive(self) -> dict[str, Any]:
        if self.messages:
            return self.messages.pop(0)
        return {"type": "http.disconnect"}


class Server:
    def __init__(self,
                 host: str,
                 port: int,
                 ssl_context: SSL.Context,
                 app,
                 **handler_options,
                 ):
        """handler_options は ConnectionHandler に渡す (max_body_size, keep_alive_timeout など)。"""
        self.host, self.port = host, port
        self.app = app
        self.ssl_context = ssl_context
        self.handler_options = handler_options

    async def start(self):
        handler = ConnectionHandler(self.app, self.ssl_context, **self.handler_options)
        self.server = await asyncio.start_server(handler.handle, self.host, self.port)
        async with self.server:
            await self.server.serve_forever()
