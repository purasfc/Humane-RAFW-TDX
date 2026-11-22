import asyncio
import socket
import h11
from OpenSSL import SSL

class ConnectionHandler:
    def __init__(self, client_socket):
        self.client_socket = client_socket
        self.conn = h11.Connection(h11.SERVER)

    async def handle(self):
        while True:
            data = await asyncio.get_event_loop().sock_recv(self.client_socket, 1024)
            if not data:
                break
            print(f"Received data: {data.decode}")

            self.conn.receive_data(data)
            event = self.conn.next_event()

            if isinstance(event, h11.Request):
                request: h11.Request = event
                print(f"Received request: {request.method.decode()} {request.target.decode()}")
                response = h11.Response(
                    status_code=200,
                    headers=[("Content-Type", "text/plain")],
                )
                
                await asyncio.get_event_loop().sock_sendall(self.client_socket, self.conn.send(response))
                await asyncio.get_event_loop().sock_sendall(self.client_socket, self.conn.send(h11.EndOfMessage()))

            elif isinstance(event, h11.Data):
                # Handle incoming data if needed
                pass

            elif isinstance(event, h11.ConnectionClosed):
                break

            elif isinstance(event, h11.Paused):
                # Handle paused state if needed
                pass

            elif isinstance(event, h11.NEED_DATA):
                # Handle need data state if needed
                pass

            elif isinstance(event, h11.Request):
                # Handle request state if needed
                pass

            elif isinstance(event, h11.EndOfMessage):
                break
        self.client_socket.close()


class Server:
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
            handler = ConnectionHandler(client_socket)
            asyncio.create_task(handler.handle())

    async def start(self):
        loop = asyncio.get_event_loop()
        await self.listen(loop)

if __name__ == "__main__":
    server = Server(host="127.0.0.1", port=8000)
    asyncio.run(server.start())