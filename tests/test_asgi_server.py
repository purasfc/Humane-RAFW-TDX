"""attester/asgi_server.py のテスト: path/query の分割、例外時の 500、ボディ上限 (413)。

h11 / pyOpenSSL / FastAPI が必要なので attester の venv で実行する:
    attester/.venv/bin/python -m unittest discover -s tests -v
"""

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "attester"))
sys.path.insert(0, str(ROOT / "relying-party"))

try:
    import fastapi
    import h11
    import OpenSSL  # noqa: F401
    MISSING_DEPS = None
except ImportError as e:
    MISSING_DEPS = f"ASGI server tests need the attester venv: {e}"

SECRET = "secret-detail-must-not-leak"
LIMIT = 1024


async def echo_app(scope, receive, send):
    """scope の path / raw_path / query_string とボディ長を返す ASGI アプリ。/boom 系は例外を投げる。"""
    if scope["path"] == "/boom":
        raise RuntimeError(SECRET)
    message = await receive()
    body = message.get("body", b"")
    if scope["path"] == "/boom-after-start":
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-length", b"100")]})
        raise RuntimeError(SECRET)

    payload = json.dumps({
        "path": scope["path"],
        "raw_path": scope["raw_path"].decode("ascii"),
        "query_string": scope["query_string"].decode("ascii"),
        "body_len": len(body),
    }).encode()
    await send({"type": "http.response.start", "status": 200,
                "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(payload)).encode())]})
    await send({"type": "http.response.body", "body": payload})


class ConnectionClosed(Exception):
    pass


def read_response(conn) -> tuple[int, bytes]:
    """AttestedConnection からレスポンスを 1 つ読む。途中で切られたら ConnectionClosed。"""
    status, body = None, bytearray()
    while True:
        try:
            event = conn.http.next_event()
        except h11.RemoteProtocolError as e:
            raise ConnectionClosed(str(e)) from e
        if event is h11.NEED_DATA:
            conn.http.receive_data(conn._recv_bytes())
        elif isinstance(event, h11.Response):
            status = event.status_code
        elif isinstance(event, h11.Data):
            body += event.data
        elif isinstance(event, h11.EndOfMessage):
            return status, bytes(body)
        elif isinstance(event, h11.ConnectionClosed):
            raise ConnectionClosed("connection closed before a response")


def send_events(conn, *events) -> None:
    for event in events:
        conn._send_bytes(conn.http.send(event))


@unittest.skipIf(MISSING_DEPS, MISSING_DEPS)
class SplitTargetTest(unittest.TestCase):
    def test_split(self):
        from asgi_server import split_target

        self.assertEqual(split_target(b"/attest"), ("/attest", b"/attest", b""))
        self.assertEqual(split_target(b"/attest?x=1&y=2"), ("/attest", b"/attest", b"x=1&y=2"))
        self.assertEqual(split_target(b"/a%20b/%E3%81%82?q=%20"), ("/a b/あ", b"/a%20b/%E3%81%82", b"q=%20"))
        # query 内の "?" は区切りとして扱わない
        self.assertEqual(split_target(b"/p?a=?b"), ("/p", b"/p", b"a=?b"))


@unittest.skipIf(MISSING_DEPS, MISSING_DEPS)
class AsgiServerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from inprocess_server import InProcessServer
        from rp_client import AttestedConnection

        cls.AttestedConnection = AttestedConnection
        cls.server = InProcessServer(echo_app, max_body_size=LIMIT)

        fastapi_app = fastapi.FastAPI()

        @fastapi_app.get("/fail")
        def fail():
            raise ValueError(SECRET)

        @fastapi_app.get("/ok")
        def ok():
            return {"ok": True}

        cls.fastapi_server = InProcessServer(fastapi_app)

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()
        cls.fastapi_server.stop()

    def connect(self, server=None):
        conn = self.AttestedConnection(*(server or self.server).address, timeout=5)
        self.addCleanup(conn.close)
        return conn

    def get_json(self, conn, target):
        status, body = conn.request("GET", target)
        self.assertEqual(status, 200, body)
        return json.loads(body)

    def assert_server_closed(self, conn):
        self.assertEqual(conn._recv_bytes(), b"", "server should have closed the connection")

    # -- path / query ---------------------------------------------------------

    def test_path_and_query(self):
        data = self.get_json(self.connect(), "/attest?x=1&y=2")
        self.assertEqual(data["path"], "/attest")
        self.assertEqual(data["raw_path"], "/attest")
        self.assertEqual(data["query_string"], "x=1&y=2")

    def test_percent_encoded_path(self):
        data = self.get_json(self.connect(), "/a%20b/%E3%81%82?q=%20&r=%2F")
        self.assertEqual(data["path"], "/a b/あ")
        self.assertEqual(data["raw_path"], "/a%20b/%E3%81%82")
        self.assertEqual(data["query_string"], "q=%20&r=%2F")

    # -- 例外時の 500 ----------------------------------------------------------

    def test_exception_before_response_returns_500(self):
        conn = self.connect()
        with self.assertLogs("attester.asgi", level="ERROR") as logs:
            status, body = conn.request("GET", "/boom")
        self.assertEqual(status, 500)
        self.assertEqual(body, b"Internal Server Error")
        self.assertNotIn(SECRET.encode(), body)
        self.assertIn(SECRET, "\n".join(logs.output))  # 詳細はログにだけ出る

        # 同じ接続も、新しい接続も使える
        self.assertEqual(self.get_json(conn, "/after")["path"], "/after")
        self.assertEqual(self.get_json(self.connect(), "/next")["path"], "/next")

    def test_exception_after_response_start_closes_connection(self):
        conn = self.connect()
        with self.assertLogs("attester.asgi", level="ERROR"):
            send_events(conn, h11.Request(method="GET", target="/boom-after-start", headers=[("Host", "x")]),
                        h11.EndOfMessage())
            with self.assertRaises(ConnectionClosed):
                read_response(conn)
        self.assertEqual(self.get_json(self.connect(), "/next")["path"], "/next")

    def test_fastapi_exception_returns_500_without_details(self):
        conn = self.connect(self.fastapi_server)
        with self.assertLogs("attester.asgi", level="ERROR"):
            status, body = conn.request("GET", "/fail")
        self.assertEqual(status, 500)
        self.assertNotIn(SECRET.encode(), body)
        # Starlette は 500 を送ってから例外を投げ直すので、レスポンス開始後の扱いになり接続は閉じられる
        self.assert_server_closed(conn)

        conn2 = self.connect(self.fastapi_server)
        self.assertEqual(conn2.request("GET", "/ok"), (200, b'{"ok":true}'))

    # -- ボディ上限 ------------------------------------------------------------

    def test_default_limit_is_1_mib(self):
        from asgi_server import DEFAULT_MAX_BODY_SIZE

        self.assertEqual(DEFAULT_MAX_BODY_SIZE, 1024 * 1024)
        self.assertEqual(self.fastapi_server.handler.max_body_size, 1024 * 1024)

    def test_body_at_limit_is_accepted(self):
        conn = self.connect()
        send_events(conn, h11.Request(method="POST", target="/echo",
                                      headers=[("Host", "x"), ("Content-Length", str(LIMIT))]),
                    h11.Data(data=b"a" * LIMIT), h11.EndOfMessage())
        status, body = read_response(conn)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["body_len"], LIMIT)

    def test_content_length_over_limit_is_rejected_before_body(self):
        conn = self.connect()
        # ヘッダだけ送り、ボディは送らない。サーバーはボディを待たずに 413 を返すはず
        send_events(conn, h11.Request(method="POST", target="/echo",
                                      headers=[("Host", "x"), ("Content-Length", str(LIMIT + 1))]))
        status, body = read_response(conn)
        self.assertEqual(status, 413)
        self.assert_server_closed(conn)

    def test_chunked_body_over_limit_is_rejected(self):
        conn = self.connect()
        send_events(conn, h11.Request(method="POST", target="/echo",
                                      headers=[("Host", "x"), ("Transfer-Encoding", "chunked")]),
                    h11.Data(data=b"a" * 600), h11.Data(data=b"a" * 600))
        status, body = read_response(conn)
        self.assertEqual(status, 413)
        self.assert_server_closed(conn)

    def test_server_keeps_working_after_413(self):
        conn = self.connect()
        send_events(conn, h11.Request(method="POST", target="/echo",
                                      headers=[("Host", "x"), ("Content-Length", str(LIMIT * 10))]))
        self.assertEqual(read_response(conn)[0], 413)
        self.assertEqual(self.get_json(self.connect(), "/next")["path"], "/next")


if __name__ == "__main__":
    unittest.main()
