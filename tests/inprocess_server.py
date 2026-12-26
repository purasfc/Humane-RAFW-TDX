"""テスト用: attester の TLS + ASGI サーバー (asgi_server.ConnectionHandler) を同じプロセスの別スレッドで起動する。

h11 / pyOpenSSL / cryptography が必要 (attester の venv で実行する)。
"""

import asyncio
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for p in (ROOT / "attester", ROOT / "relying-party"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))


class InProcessServer:
    """空いているポートで ConnectionHandler(app, ...) を起動する。handler_options は ConnectionHandler に渡す。"""

    def __init__(self, app, **handler_options):
        import asgi_server
        from cert_gen import generate_tls_cert

        self._tmp = tempfile.TemporaryDirectory()
        priv_pem, cert_pem, _ = generate_tls_cert()
        cert_path, key_path = Path(self._tmp.name, "cert.pem"), Path(self._tmp.name, "key.pem")
        cert_path.write_bytes(cert_pem)
        key_path.write_bytes(priv_pem)
        ctx = asgi_server.make_server_context(str(cert_path), str(key_path))
        self.handler = asgi_server.ConnectionHandler(app, ctx, **handler_options)

        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._loop.run_forever, name="asgi-server", daemon=True)
        self._thread.start()
        fut = asyncio.run_coroutine_threadsafe(
            asyncio.start_server(self.handler.handle, "127.0.0.1", 0), self._loop
        )
        self._server = fut.result(timeout=5)
        self.address: tuple[str, int] = self._server.sockets[0].getsockname()[:2]

    async def _shutdown(self) -> None:
        self._server.close()
        # keep-alive 待ちの接続ハンドラが残っていれば止める
        tasks = [t for t in asyncio.all_tasks() if t is not asyncio.current_task()]
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    def stop(self) -> None:
        asyncio.run_coroutine_threadsafe(self._shutdown(), self._loop).result(timeout=5)
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join(timeout=5)
        self._loop.close()
        self._tmp.cleanup()
