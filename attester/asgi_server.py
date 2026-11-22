import asyncio
import socket
import h11
from OpenSSL import SSL

class ASGIServer:
    def __init__(self,
                 host: str,
                 port: int):
        self.host = host
        self.port = port
        self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server_socket.bind((self.host, self.port))
        self.server_socket.setblocking(False)

    async def listen(self, loop):
        self.server_socket.listen()
        print(f"Listening on {self.host}:{self.port}")

        while True:
            client_socket, addr = await loop.sock_accept(self.server_socket)
            print(f"Accepted connection from {addr}")


    async def start(self):
        loop = asyncio.get_event_loop()
        await self.listen(loop)

if __name__ == "__main__":
    server = ASGIServer(host="127.0.0.1", port=8000)
    asyncio.run(server.start())