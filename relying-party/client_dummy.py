import socket, hashlib, json
from OpenSSL import SSL
from cryptography.hazmat.primitives import serialization
from quote_parse import extract_report_data

EXPORTER_LABEL = b"EXPORTER-Channel-Binding"

ctx = SSL.Context(SSL.TLS_CLIENT_METHOD)
ctx.set_min_proto_version(SSL.TLS1_3_VERSION)
ctx.set_verify(SSL.VERIFY_NONE)

sock = socket.create_connection(("127.0.0.1", 8000))
conn = SSL.Connection(ctx, sock)
conn.set_connect_state()
conn.do_handshake()

cb = conn.export_keying_material(EXPORTER_LABEL, 32)
cert = conn.get_peer_certificate(as_cryptography=True)
spki = cert.public_key().public_bytes(
    serialization.Encoding.DER,
    serialization.PublicFormat.SubjectPublicKeyInfo
)

pubkey_hash = hashlib.sha256(spki).digest()
expected = hashlib.sha512(cb + pubkey_hash).digest()

conn.sendall(
    b"GET /attest HTTP/1.1\r\nHost: 127.0.0.1:8000\r\nConnection: close\r\n\r\n"
)

resp = b""
while True:
    try:
        chunk = conn.recv(4096)
    except SSL.Error:
        break
    if not chunk:
        break
    resp += chunk

data = json.loads(resp.split(b"\r\n\r\n", 1)[1])
quote = bytes.fromhex(data["quote"])

# 3. quote v4 の offset 568..632 が REPORTDATA
actual = extract_report_data(quote)
print("match:", actual == expected)