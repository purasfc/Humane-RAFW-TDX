import asyncio
import hashlib
import itertools
import logging
from typing import Any
import OpenSSL
import h11
from OpenSSL import SSL
import fastapi
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from pathlib import Path


app = fastapi.FastAPI()

@app.get("/")
def root():
    return "Hello, World!"

@app.post("/test")
def test_endpoint(data: dict):
    # expecting data to be a dictionary with a "message" key
    return {"received_data": data}
    
EXPORTER_LABEL = b"EXPORTER-Channel-Binding"
logger = logging.getLogger("attester.asgi")
CERT_DIR = Path(__file__).resolve().parent / "certs"

def make_server_context(certs_path: str, key_path: str) -> SSL.Context:
    ctx = SSL.Context(SSL.TLS_SERVER_METHOD)
    ctx.set_min_proto_version(SSL.TLS1_3_VERSION)
    ctx.use_certificate_chain_file(certs_path)
    ctx.use_privatekey_file(key_path)
    ctx.check_privatekey()

    ctx.set_options(SSL.OP_NO_TICKET)
    ctx.set_options(SSL.OP_NO_COMPRESSION)
    print(ctx)

    return ctx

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
        self._conn_ids = itertools.count(1)

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        # 接続ごとに TLS / h11 / ASGI の状態を新しく作る
        conn_id = next(self._conn_ids)
        ssl_conn = SSL.Connection(self.ssl_context, None)
        ssl_conn.set_accept_state()
        tls_terminal = TLSTerminal(ssl_conn, reader, writer)
        conn = h11.Connection(h11.SERVER)
        asgi = ASGI(self.app, conn, tls_terminal, writer)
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
                elif isinstance(event, h11.Data):
                    body += event.data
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
                    await asgi.run(request, bytes(body), attestation)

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

class ASGI:
    def __init__(self, app, connection: h11.Connection, tls_terminal: TLSTerminal, writer: asyncio.StreamWriter):
        self.app = app
        self.connection = connection
        self.tls_terminal = tls_terminal
        self.writer = writer

    async def run(self, request, body, attestation: dict[str, bytes]):
        self.scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": request.method.decode(),
            "scheme": "https",
            "path": request.target.decode(),
            "raw_path": request.target,
            "root_path": "",
            "headers": [(k, v) for k, v in request.headers],
            "query_string": b"",
            "client": self.writer.get_extra_info("peername"),
            "server": self.writer.get_extra_info("sockname"),
            "extensions": {"attestation": dict(attestation)},
        }
        self.messages: list[dict[str, Any]] = [
            {"type": "http.request", "body": body, "more_body": False}
        ]

        await self.app(self.scope, self.receive, self.send)

    async def send(self, message: dict[str, Any]):
        # Handle sending messages to the client
        logger.debug("Sending message: %s", message)
        if message["type"] == "http.response.start":
            status_code = message["status"]
            headers = [(k, v) for k, v in message.get("headers", [])]
            response = h11.Response(status_code=status_code, headers=headers)
            await self.tls_terminal.send(self.connection.send(response))
        elif message["type"] == "http.response.body":
            body = message.get("body", b"")
            await self.tls_terminal.send(self.connection.send(h11.Data(data=body)))
            if not message.get("more_body", False):
                await self.tls_terminal.send(self.connection.send(h11.EndOfMessage()))
        

    async def receive(self) -> dict[str, Any]:
        # Handle receiving messages from the client
        logger.debug("Receiving message: %s", self.messages)
        if self.messages:
            return self.messages.pop(0)
        return {"type": "http.disconnect"}


class Server:
    def __init__(self,
                 host: str,
                 port: int,
                 ssl_context: SSL.Context,
                 app: fastapi.FastAPI = app,
                 ):
        self.host, self.port = host, port
        self.app = app
        self.ssl_context = ssl_context

    async def start(self):
        handler = ConnectionHandler(self.app, self.ssl_context)
        self.server = await asyncio.start_server(handler.handle, self.host, self.port)
        async with self.server:
            await self.server.serve_forever()

if __name__ == "__main__":
    ssl_context = make_server_context(
        certs_path=(CERT_DIR / "server.crt"),
        key_path=(CERT_DIR / "server.key")
        )
    server = Server(host="127.0.0.1", port=8000, ssl_context=ssl_context, app=app)
    asyncio.run(server.start())
