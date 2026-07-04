import socket
import threading


HOST = "127.0.0.1"

HTTP_SERVICES = [
    {
        "port": 8081,
        "name": "Apache 2.4.49 demo",
        "server": "Apache/2.4.49",
        "body": "Apache 2.4.49 banner lab",
    },
    {
        "port": 8082,
        "name": "Apache 2.4.50 demo",
        "server": "Apache/2.4.50",
        "body": "Apache 2.4.50 banner lab",
    },
    {
        "port": 8083,
        "name": "nginx 1.3.13 demo",
        "server": "nginx/1.3.13",
        "body": "nginx 1.3.13 banner lab",
    },
    {
        "port": 8084,
        "name": "Apache 2.4.59 recent CVE demo",
        "server": "Apache/2.4.59",
        "body": "Apache 2.4.59 recent CVE banner lab",
    },
    {
        "port": 8085,
        "name": "Apache 2.4.64 recent CVE demo",
        "server": "Apache/2.4.64",
        "body": "Apache 2.4.64 recent CVE banner lab",
    },
    {
        "port": 8086,
        "name": "nginx 1.26.2 recent CVE demo",
        "server": "nginx/1.26.2",
        "body": "nginx 1.26.2 recent CVE banner lab",
    },
]

TEXT_SERVICES = [
    {
        "port": 2222,
        "name": "OpenSSH 7.2 demo",
        "banner": "SSH-2.0-OpenSSH_7.2\r\n",
    },
    {
        "port": 2223,
        "name": "OpenSSH 9.7 recent CVE demo",
        "banner": "SSH-2.0-OpenSSH_9.7\r\n",
    },
]


def run_http_service(config: dict) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((HOST, config["port"]))
        server.listen(20)
        print(f"{config['name']} listening on http://{HOST}:{config['port']}")
        while True:
            client, _address = server.accept()
            with client:
                try:
                    client.recv(2048)
                except OSError:
                    pass
                body = config["body"].encode("utf-8")
                response = (
                    "HTTP/1.1 200 OK\r\n"
                    f"Server: {config['server']}\r\n"
                    "Content-Type: text/plain\r\n"
                    f"Content-Length: {len(body)}\r\n"
                    "Connection: close\r\n"
                    "\r\n"
                ).encode("ascii") + body
                client.sendall(response)


def run_text_service(config: dict) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((HOST, config["port"]))
        server.listen(20)
        print(f"{config['name']} listening on {HOST}:{config['port']}")
        while True:
            client, _address = server.accept()
            with client:
                client.sendall(config["banner"].encode("ascii"))


def main() -> None:
    print("CSS-ClaraSecurityScanner local banner lab")
    print("This lab only exposes safe version banners for CVE lookup testing.")
    print("Scan target: 127.0.0.1")
    print("Suggested port range: 2222-8086")
    print()

    for config in HTTP_SERVICES:
        threading.Thread(target=run_http_service, args=(config,), daemon=True).start()
    for config in TEXT_SERVICES:
        threading.Thread(target=run_text_service, args=(config,), daemon=True).start()

    input("Press Enter to stop the lab...\n")


if __name__ == "__main__":
    main()
