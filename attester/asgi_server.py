import asyncio
import socket
from typing import Any
import h11
from OpenSSL import SSL
import fastapi

app = fastapi.FastAPI()

@app.get("/")
def root():
    return "Hello, World!"

@app.post("/test")
def test_endpoint(data: dict):
    # expecting data to be a dictionary with a "message" key
    return {"received_data": data}

class ConnectionHandler:
    def __init__(self, client_socket, app):
        self.client_socket = client_socket
        self.app = app
        self.conn = h11.Connection(h11.SERVER)
        self.asgi = ASGI(app, self.conn, self.client_socket)

    async def handle(self):
        body = bytearray()
        while True:
            event = self.conn.next_event()

            if isinstance(event, h11.Request):
                request: h11.Request = event
                print(f"Received request: {request.method.decode()} {request.target.decode()}")
                print(f"event: {type(event)} headers: {request.headers}")
                continue

            elif isinstance(event, h11.Data):
                # Handle incoming data if needed
                body += event.data
                continue
            elif isinstance(event, h11.ConnectionClosed):
                continue
            elif isinstance(event, h11.PAUSED):
                # Handle paused state if needed
                continue
            elif event is h11.NEED_DATA:
                # Handle need data state if needed
                self.conn.receive_data(await asyncio.get_event_loop().sock_recv(self.client_socket, 4096))
                continue
            elif isinstance(event, h11.EndOfMessage):
                if not request:
                    return
                print(f"End of message for request: {request.method.decode()} {request.target.decode()}")
                await self.asgi.run(request, body)
                break

        self.client_socket.close()

class ASGI:
    def __init__(self, app, connection, socket):
        self.app = app
        self.connection = connection
        self.socket = socket

    async def run(self, request, body):
        self.scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": request.method.decode(),
            "scheme": "http",
            "path": request.target.decode(),
            "raw_path": request.target,
            "root_path": "",
            "headers": [(k, v) for k, v in request.headers],
            "query_string": b"",
            "client": self.socket.getpeername(),
            "server": self.socket.getsockname(),
        }
        self.messages: list[dict[str, Any]] = [
            {"type": "http.request", "body": body, "more_body": False}
        ]

        await self.app(self.scope, self.receive, self.send)

    async def send(self, message: dict[str, Any]):
        # Handle sending messages to the client
        print(f"Sending message: {message}")
        if message["type"] == "http.response.start":
            status_code = message["status"]
            headers = [(k, v) for k, v in message.get("headers", [])]
            response = h11.Response(status_code=status_code, headers=headers)
            await asyncio.get_event_loop().sock_sendall(self.socket, self.connection.send(response))
        elif message["type"] == "http.response.body":
            body = message.get("body", b"")
            await asyncio.get_event_loop().sock_sendall(self.socket, self.connection.send(h11.Data(data=body)))
            if not message.get("more_body", False):
                await asyncio.get_event_loop().sock_sendall(self.socket, self.connection.send(h11.EndOfMessage()))
        

    async def receive(self) -> dict[str, Any]:
        # Handle receiving messages from the client
        print(f"Receiving message: {self.messages}")
        if self.messages:
            return self.messages.pop(0)
        return {"type": "http.disconnect"}


class Server:
    def __init__(self,
                 host: str,
                 port: int,
                 app: fastapi.FastAPI = app):
        self.host = host
        self.port = port
        self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server_socket.bind((self.host, self.port))
        self.server_socket.setblocking(False)
        self.app = app

    async def listen(self, loop):
        self.server_socket.listen()
        print(f"Listening on {self.host}:{self.port}")

        while True:
            client_socket, addr = await loop.sock_accept(self.server_socket)
            print(f"Accepted connection from {addr}")
            handler = ConnectionHandler(client_socket, self.app)
            asyncio.create_task(handler.handle())

    async def start(self):
        loop = asyncio.get_event_loop()
        await self.listen(loop)

if __name__ == "__main__":
    server = Server(host="127.0.0.1", port=8000, app=app)
    asyncio.run(server.start())
