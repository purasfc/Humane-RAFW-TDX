from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel
import ssl
import base64
import hashlib
import subprocess
from asgi_server import Server, make_server_context
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from cert_gen import generate_tls_cert
from dummy_quote import build_dummy_quote
# from tdx_wrapper import get_tdx_quote

IMA_LOG_PATH = "/sys/kernel/security/ima/ascii_runtime_measurements"

priv_pem, cert_pem, cert_hash = generate_tls_cert()

if len(cert_hash) != 32:
    raise RuntimeError("cert_hash must be 32 bytes.")

app = FastAPI()

class AttestRequest(BaseModel):
    nonce: str

class AddRequest(BaseModel):
    a: int
    b: int


def get_ima_log():
    try:
        with open(IMA_LOG_PATH, "rb") as f:
            return f.read()
    except Exception as e:
        raise RuntimeError(f"Failed to read IMA log: {e}")


def get_tdeventlog():
    try:
        result = subprocess.run(
            ["tdeventlog"],
            capture_output=True,
            timeout=30,
        )
        return result.stderr
    except FileNotFoundError:
        raise RuntimeError("tdeventlog command not found.")
    except subprocess.TimeoutExpired:
        raise RuntimeError("tdeventlog command timed out.")

def get_tdx_quote_dummy(report_data: bytes) -> bytes:
    # 本物の quote v4 と同じ配置のダミー (REPORTDATA は offset 568)
    return build_dummy_quote(report_data)

def get_ima_log_dummy():
    # Dummy IMA log for testing purposes
    return b"Dummy IMA log data"

def get_tdeventlog_dummy():
    # Dummy tdeventlog for testing purposes
    return b"Dummy tdeventlog data"

def get_pubkeyhash_from_cert(cert_pem: bytes) -> bytes:
    cert = x509.load_pem_x509_certificate(cert_pem)
    spki = cert.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    return hashlib.sha256(spki).digest()

@app.get("/attest")
def attest(request: Request):

    cb: bytes = request.scope["extensions"]["attestation"]["channel_binding"]

    pubkeyhash = get_pubkeyhash_from_cert(cert_pem=cert_pem)

    report_data = hashlib.sha512(cb + pubkeyhash).digest()
    
    assert len(report_data) == 64

    try:
        quote = get_tdx_quote_dummy(report_data)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"TDX Quote error: {e}")

    return {
        "quote": quote.hex(),
        "tls_cert": cert_pem.decode(),
        "cert_hash": cert_hash.hex(),
    }

@app.post("/add")
def add(req: AddRequest):

    result = req.a + req.b

    return {
        "result": result
    }

@app.get("/test")
def test(request: Request):
    cb: bytes = request.scope["extensions"]["attestation"]["channel_binding"]
    print(cb)
    return {"channel_binding" : cb.hex()}

if __name__ == "__main__":
    # 証明書を書き出し
    with open("tls_cert.pem", "wb") as f:
        f.write(cert_pem)
    with open("tls_key.pem", "wb") as f:
        f.write(priv_pem)

    ctx = make_server_context("tls_cert.pem", "tls_key.pem")
    print(type(ctx))

    server = Server(host="127.0.0.1", port=8000, ssl_context=ctx, app=app)
    import asyncio
    asyncio.run(server.start())
