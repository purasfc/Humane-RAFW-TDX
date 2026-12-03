"""中継プロキシと REPORTDATA 改ざんの攻撃テスト。

attester (asgi_server + api.app、ダミーの quote/ログ) と relay_proxy を空いているポートで起動し、
rp_client.run_session() (本番の RP と同じ流れ) で接続する。

h11 / pyOpenSSL / FastAPI が必要なので attester の venv で実行する:
    attester/.venv/bin/python -m unittest discover -s tests -v
"""

import asyncio
import os
import sys
import tempfile
import threading
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "attester"))
sys.path.insert(0, str(ROOT / "relying-party"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

try:
    import fastapi  # noqa: F401
    import h11  # noqa: F401
    import OpenSSL  # noqa: F401
    MISSING_DEPS = None
except ImportError as e:
    MISSING_DEPS = f"attack tests need the attester venv: {e}"


class InProcessAttester:
    """本物の attester (asgi_server.ConnectionHandler + api.app) を別スレッドのイベントループで起動する。"""

    def __init__(self):
        # このテストはダミーの quote/ログを前提にする (TDX 実機上でも)
        os.environ["ATTESTER_QUOTE_SOURCE"] = "dummy"
        os.environ["ATTESTER_LOG_SOURCE"] = "dummy"
        import api
        import asgi_server
        from cert_gen import generate_tls_cert

        self._tmp = tempfile.TemporaryDirectory()
        priv_pem, cert_pem, _ = generate_tls_cert()
        cert_path, key_path = Path(self._tmp.name, "cert.pem"), Path(self._tmp.name, "key.pem")
        cert_path.write_bytes(cert_pem)
        key_path.write_bytes(priv_pem)
        ctx = asgi_server.make_server_context(str(cert_path), str(key_path))
        handler = asgi_server.ConnectionHandler(api.app, ctx)

        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._loop.run_forever, name="attester", daemon=True)
        self._thread.start()
        fut = asyncio.run_coroutine_threadsafe(asyncio.start_server(handler.handle, "127.0.0.1", 0), self._loop)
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


@unittest.skipIf(MISSING_DEPS, MISSING_DEPS)
class RelayAttackTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import rp_client
        from appraisal import decide_with_reason
        from relay_proxy import RelayProxy
        from verifier import DummyVerifier

        cls.rp_client = rp_client
        cls.decide_with_reason = staticmethod(decide_with_reason)
        cls.RelayProxy, cls.DummyVerifier = RelayProxy, DummyVerifier
        with open(ROOT / "relying-party" / "reference_template.toml", "rb") as f:
            cls.reference = tomllib.load(f)
        cls.attester = InProcessAttester()

    @classmethod
    def tearDownClass(cls):
        cls.attester.stop()

    def run_rp(self, address):
        return self.rp_client.run_session(*address, self.DummyVerifier(), self.reference, a=100, b=200, verbose=False)

    def start_proxy(self, mode):
        proxy = self.RelayProxy(self.attester.address, mode).start()
        self.addCleanup(proxy.stop)
        return proxy

    def relayed(self, proxy):
        """プロキシが中継した 1 本の接続の記録 (接続が閉じるまで待つ)。"""
        self.assertEqual(len(proxy.connections), 1)
        rec = proxy.connections[0]
        self.assertTrue(rec.closed.wait(timeout=5), "proxy connection did not close")
        return rec

    def reason(self, outcome):
        return self.decide_with_reason(outcome.result, outcome.channel_binding, outcome.peer_spki_sha256)[1]

    # -- シナリオ ---------------------------------------------------------------

    def test_A_direct_connection_is_accepted(self):
        outcome = self.run_rp(self.attester.address)
        self.assertTrue(outcome.result.allowed, outcome.result.reasons)
        self.assertTrue(outcome.trusted)
        self.assertEqual(outcome.add_result, 300)

    def test_B_passthrough_relay_is_rejected(self):
        proxy = self.start_proxy("passthrough")
        outcome = self.run_rp(proxy.address)
        rec = self.relayed(proxy)

        # quote 自体は正しい (Verifier は許可する) が、別の TLS セッションに結びついている
        self.assertTrue(outcome.result.allowed, outcome.result.reasons)
        self.assertNotEqual(rec.cb_rp, rec.cb_attester)
        self.assertEqual(outcome.channel_binding, rec.cb_rp)
        self.assertEqual(outcome.peer_spki_sha256, proxy.spki_sha256)

        self.assertFalse(outcome.trusted)
        self.assertIn("REPORTDATA does not match", self.reason(outcome))
        self.assertIsNone(outcome.add_result)
        self.assertEqual(rec.requests, [("GET", "/attest")], "RP must not send anything after /attest")

    def test_C_tampered_report_data_is_rejected(self):
        proxy = self.start_proxy("tamper")
        outcome = self.run_rp(proxy.address)
        rec = self.relayed(proxy)

        self.assertTrue(rec.rewritten)
        self.assertFalse(outcome.trusted)
        self.assertIn("REPORTDATA does not match", self.reason(outcome))
        self.assertIsNone(outcome.add_result)
        self.assertEqual(rec.requests, [("GET", "/attest")], "RP must not send anything after /attest")

    def test_D_forged_report_data_is_ACCEPTED_with_dummy_verifier_KNOWN_LIMITATION(self):
        """既知の制約: forge は DummyVerifier では防げない。

        プロキシが REPORTDATA を SHA512(cb_rp || SPKI_proxy) に書き換えると、decide() の比較は一致する。
        書き換えで quote の署名は壊れるが、ダミー quote には署名が無く DummyVerifier は署名を検証しないので、
        RP は攻撃者の接続を信頼して /add を送ってしまう。
        これを防ぐのは本物の quote + QvlVerifier の署名検証だけ (実機確認の手順は tests/attack/README.md)。
        このテストが失敗するようになったら (= ダミーでも拒否されるようになったら)、この前提を見直すこと。
        """
        proxy = self.start_proxy("forge")
        outcome = self.run_rp(proxy.address)
        rec = self.relayed(proxy)

        self.assertTrue(rec.rewritten)
        self.assertTrue(outcome.trusted)
        self.assertEqual(outcome.add_result, 300)
        self.assertEqual(rec.requests, [("GET", "/attest"), ("POST", "/add")],
                         "with the dummy verifier the forged quote is accepted and /add reaches the attacker")


if __name__ == "__main__":
    unittest.main()
