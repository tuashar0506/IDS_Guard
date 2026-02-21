import os
import ssl
import json
import socket
import time
import secrets

HOST = "127.0.0.1"
PORT = 8443

BASE_DIR = os.path.dirname(__file__)
CA_CERT = os.path.join(BASE_DIR, "cert", "server.crt")

def tls_request(payload: dict) -> dict:
    payload["ts"] = int(time.time())
    payload["nonce"] = secrets.token_hex(16)

    ctx = ssl.create_default_context(cafile=CA_CERT)
    ctx.check_hostname = False

    with socket.create_connection((HOST, PORT)) as sock:
        with ctx.wrap_socket(sock, server_hostname=HOST) as ssock:
            ssock.sendall(json.dumps(payload).encode("utf-8"))
            data = ssock.recv(65535)
            return json.loads(data.decode("utf-8"))

if __name__ == "__main__":
    # Send multiple failed attempts to trigger block
    for i in range(1, 5):
        resp = tls_request({
            "action": "login_attempt",
            "ip": "192.168.1.50",
            "login_user": "victim",
            "success": False
        })
        print(i, resp)
