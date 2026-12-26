import argparse
import asyncio
import base64
import hashlib
import logging

from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel

from asgi_server import DEFAULT_MAX_BODY_SIZE, Server, make_server_context
from cert_gen import generate_tls_cert
from log_source import LogSource, default_log_source
from quote_source import QuoteSource, default_quote_source

logger = logging.getLogger("attester")

app = FastAPI()

# quote の取得元。ATTESTER_QUOTE_SOURCE=tdx|dummy で切り替え (未指定なら /dev/tdx_guest の有無で自動選択)
quote_source: QuoteSource = default_quote_source()
# ログの取得元。ATTESTER_LOG_SOURCE=linux|dummy で切り替え (未指定なら OS で自動選択)
log_source: LogSource = default_log_source()


class AddRequest(BaseModel):
    a: int
    b: int


def compute_report_data(cb: bytes, spki_sha256: bytes) -> bytes:
    """REPORTDATA = SHA512(cb || SHA256(SPKI))。"""
    return hashlib.sha512(cb + spki_sha256).digest()


@app.get("/attest")
def attest(request: Request):
    attestation = request.scope["extensions"]["attestation"]
    cb: bytes = attestation["channel_binding"]
    # TLS 層で実際に使った証明書の SHA256(SPKI)
    spki_sha256: bytes = attestation["spki_sha256"]

    report_data = compute_report_data(cb, spki_sha256)
    assert len(report_data) == 64

    try:
        quote = quote_source.get_quote(report_data)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"TDX Quote error: {e}")

    # CCEL は OS 起動後に伸びないので、quote の後に読んでよい
    try:
        event_log = log_source.get_event_log()
    except OSError as e:
        raise HTTPException(status_code=500, detail=f"Log read error: {e}")

    return {
        "quote": quote.hex(),
        "event_log": base64.b64encode(event_log).decode(),
        # 確認用: REPORTDATA の計算に使った SPKI ハッシュ
        "spki_sha256": spki_sha256.hex(),
    }


@app.post("/add")
def add(req: AddRequest):

    result = req.a + req.b

    return {
        "result": result
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--cert", help="TLS 証明書 (PEM)。省略時は自己署名証明書を生成する")
    parser.add_argument("--key", help="TLS 秘密鍵 (PEM)。--cert と一緒に指定する")
    parser.add_argument("--max-body-size", type=int, default=DEFAULT_MAX_BODY_SIZE,
                        help=f"リクエストボディの上限 (バイト、既定 {DEFAULT_MAX_BODY_SIZE})。超えると 413")
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

    if bool(args.cert) != bool(args.key):
        parser.error("--cert and --key must be given together")

    if args.cert:
        cert_path, key_path = args.cert, args.key
    else:
        # 証明書を生成して書き出し
        priv_pem, cert_pem, _ = generate_tls_cert()
        cert_path, key_path = "tls_cert.pem", "tls_key.pem"
        with open(cert_path, "wb") as f:
            f.write(cert_pem)
        with open(key_path, "wb") as f:
            f.write(priv_pem)

    ctx = make_server_context(cert_path, key_path)
    logger.info("TLS cert: %s", cert_path)
    logger.info("quote source: %s", type(quote_source).__name__)
    logger.info("log source: %s", type(log_source).__name__)
    logger.info("max request body: %d bytes", args.max_body_size)

    server = Server(host="127.0.0.1", port=8000, ssl_context=ctx, app=app, max_body_size=args.max_body_size)
    asyncio.run(server.start())
