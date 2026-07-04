import socket
import re
import ssl
from threading import Thread, Lock
from queue import Empty, Queue
from datetime import datetime
from port_scanner_pro.core.logger import logger_instance
from port_scanner_pro.config.settings import ScannerConfig
from port_scanner_pro.scanner.models import PortResult, ScanResult


class PortScanner:
    """
    Multithreaded port scanner for efficient network scanning.

    Features:
    - Multithreaded scanning for performance
    - Configurable thread count and timeouts
    - Thread-safe port result collection
    - Detailed logging and error handling
    """

    def __init__(self, config: ScannerConfig = None):
        """
        Initialize port scanner with configuration.

        Args:
            config: ScannerConfig object with scanner settings
        """
        self.config = config or ScannerConfig()
        self.host = None
        self.port_queue = Queue()
        self.results = []
        self.results_lock = Lock()
        self.start_time = None
        self.end_time = None
        self.progress_callback = None
        self.stop_event = None

    def scan(self, host: str, start_port: int, end_port: int, progress_callback=None, stop_event=None) -> ScanResult:
        """
        Scan ports on specified host.

        Args:
            host: Target hostname or IP address
            start_port: Starting port number
            end_port: Ending port number

        Returns:
            ScanResult: Complete scan results
        """
        self.host = host
        self.port_queue = Queue()
        self.results = []
        self.progress_callback = progress_callback
        self.stop_event = stop_event
        self.start_time = datetime.now()

        logger_instance.info(f"Starting port scan on {host} ({start_port}-{end_port})")
        logger_instance.info(f"Using {self.config.num_threads} threads with {self.config.connection_timeout}s timeout")

        for port in range(start_port, end_port + 1):
            self.port_queue.put(port)

        threads = []
        for _ in range(self.config.num_threads):
            thread = Thread(target=self._worker, daemon=True)
            thread.start()
            threads.append(thread)

        for thread in threads:
            thread.join()
        self.end_time = datetime.now()

        logger_instance.info(f"Scan completed in {self.end_time - self.start_time}")

        return self._create_scan_result(start_port, end_port)

    def _worker(self):
        """Worker thread that processes ports from queue."""
        while True:
            if self.stop_event is not None and self.stop_event.is_set():
                break
            try:
                port = self.port_queue.get_nowait()
            except Empty:
                break
            try:
                self._scan_port(port)
            except Exception as e:
                logger_instance.error(f"Error scanning port {port}: {str(e)}")
            finally:
                self.port_queue.task_done()


    def _scan_port(self, port: int):
        """
        Scan a single port on the target host and grab banner if open.

        Args:
            port: Port number to scan
        """
        scan_event = {
            "port": port,
            "status": "closed",
            "service": None,
            "banner": None,
            "server": None,
            "version": None,
        }
        try:
            socket_obj = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            socket_obj.settimeout(self.config.connection_timeout)

            result = socket_obj.connect_ex((self.host, port))
            is_open = result == 0

            service = None
            banner = None

            if is_open:
                logger_instance.info(f"Port {port} is OPEN")
                # Try to grab banner
                try:
                    service, banner = self._banner_grab(port, socket_obj)
                except Exception as e:
                    logger_instance.debug(f"Banner grab failed for port {port}: {str(e)}")

                service = service or self._guess_service(port)
                server, version = self._extract_server_version(banner)
                scan_event.update(
                    {
                        "status": "open",
                        "service": service,
                        "banner": banner,
                        "server": server,
                        "version": version,
                    }
                )
                port_result = PortResult(
                    host=self.host,
                    port=port,
                    is_open=True,
                    service=service,
                    banner=banner,
                    server=server,
                    version=version
                )

                with self.results_lock:
                    self.results.append(port_result)
            elif self.config.show_closed_ports:
                logger_instance.debug(f"Port {port} is closed")

            socket_obj.close()

        except socket.timeout:
            logger_instance.debug(f"Port {port}: Timeout")
            scan_event["status"] = "timeout"
        except Exception as e:
            logger_instance.error(f"Port {port}: {str(e)}")
            scan_event["status"] = "error"
            scan_event["banner"] = str(e)
        finally:
            if self.progress_callback:
                self.progress_callback(scan_event)

    def _banner_grab(self, port: int, sock: socket.socket):
        """
        Attempt to grab the service banner for a given port.
        Returns (service, banner) tuple.
        """
        # Common port to service mapping
        port_service_map = {
            21: "ftp",
            22: "ssh",
            23: "telnet",
            25: "smtp",
            53: "dns",
            80: "http",
            110: "pop3",
            143: "imap",
            443: "https",
            465: "smtps",
            587: "smtp",
            993: "imaps",
            995: "pop3s",
            3306: "mysql",
            5432: "postgresql",
            6379: "redis",
            3389: "rdp",
            5900: "vnc",
            8080: "http-proxy",
            8443: "https",
            27017: "mongodb",
        }
        service = port_service_map.get(port, self._guess_service(port))
        banner = None

        try:
            if service in {"http", "https", "http-proxy"} or self._is_likely_http_port(port):
                banner = self._grab_http_banner(port, sock, service == "https" or port in [443, 8443])
            elif service in {"ftp", "ssh", "telnet", "pop3", "imap", "vnc"}:
                banner = self._recv_text_banner(sock)
            elif service in {"smtp", "smtps"}:
                banner = self._grab_smtp_banner(sock, use_tls=service == "smtps" or port == 465)
            elif service in {"pop3s", "imaps"}:
                banner = self._grab_tls_text_banner(sock)
            elif service == "mysql" or port == 3306:
                banner = self._grab_mysql_banner(sock)
            elif service == "redis" or port == 6379:
                banner = self._grab_redis_banner(sock)
            elif service == "postgresql" or port == 5432:
                banner = self._grab_postgresql_banner(sock)
            else:
                # For other protocols, just try to receive banner
                banner = self._recv_text_banner(sock)
        except Exception as e:
            banner = None

        return service, banner

    def _recv_text_banner(self, sock: socket.socket, size: int = 2048) -> str:
        """Read a plain text service banner from a connected socket."""
        sock.settimeout(max(self.config.connection_timeout, 1.0))
        data = sock.recv(size)
        return data.decode(errors="ignore").strip()

    def _grab_tls_text_banner(self, sock: socket.socket) -> str:
        """Read a text banner from a TLS-wrapped service."""
        context = ssl._create_unverified_context()
        tls_sock = context.wrap_socket(sock, server_hostname=self.host)
        return self._recv_text_banner(tls_sock)

    def _grab_http_banner(self, port: int, sock: socket.socket, use_tls: bool) -> str:
        """Grab HTTP response headers, using TLS/SNI for HTTPS services."""
        timeout = max(self.config.connection_timeout, 1.5)
        request = (
            f"HEAD / HTTP/1.1\r\n"
            f"Host: {self.host}\r\n"
            "User-Agent: CSS-CLaraSecurityScanner/1.0\r\n"
            "Accept: */*\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii", errors="ignore")

        http_sock = sock
        if use_tls:
            context = ssl._create_unverified_context()
            http_sock = context.wrap_socket(sock, server_hostname=self.host)

        http_sock.settimeout(timeout)
        http_sock.sendall(request)
        chunks = []
        while True:
            try:
                data = http_sock.recv(2048)
            except socket.timeout:
                break
            if not data:
                break
            chunks.append(data)
            if b"\r\n\r\n" in b"".join(chunks):
                break
        return self._parse_http_banner(b"".join(chunks))

    def _grab_smtp_banner(self, sock: socket.socket, use_tls: bool = False) -> str:
        """Grab SMTP greeting and EHLO capabilities."""
        smtp_sock = sock
        if use_tls:
            context = ssl._create_unverified_context()
            smtp_sock = context.wrap_socket(sock, server_hostname=self.host)

        smtp_sock.settimeout(max(self.config.connection_timeout, 1.5))
        parts = []
        try:
            parts.append(smtp_sock.recv(2048).decode(errors="ignore").strip())
        except socket.timeout:
            pass

        smtp_sock.sendall(f"EHLO {self.host}\r\n".encode("ascii", errors="ignore"))
        try:
            parts.append(smtp_sock.recv(4096).decode(errors="ignore").strip())
        except socket.timeout:
            pass
        return " | ".join(part for part in parts if part)

    def _grab_mysql_banner(self, sock: socket.socket) -> str:
        """Parse the MySQL initial handshake packet for server version."""
        sock.settimeout(max(self.config.connection_timeout, 1.5))
        data = sock.recv(2048)
        if len(data) < 6:
            return data.decode(errors="ignore").strip()

        payload = data[4:]
        protocol_version = payload[0]
        end = payload.find(b"\x00", 1)
        if end == -1:
            return data.decode(errors="ignore").strip()

        server_version = payload[1:end].decode(errors="ignore").strip()
        return f"MySQL/{server_version} protocol/{protocol_version}"

    def _grab_redis_banner(self, sock: socket.socket) -> str:
        """Ask Redis for server info and extract redis_version when available."""
        sock.settimeout(max(self.config.connection_timeout, 1.5))
        sock.sendall(b"*1\r\n$4\r\nINFO\r\n")
        data = sock.recv(4096).decode(errors="ignore")
        match = re.search(r"redis_version:([^\r\n]+)", data)
        if match:
            return f"Redis/{match.group(1).strip()}"
        return data.strip()

    def _grab_postgresql_banner(self, sock: socket.socket) -> str:
        """Send a PostgreSQL SSLRequest to confirm PostgreSQL protocol exposure."""
        sock.settimeout(max(self.config.connection_timeout, 1.5))
        sock.sendall(b"\x00\x00\x00\x08\x04\xd2\x16/")
        data = sock.recv(1)
        if data in {b"S", b"N"}:
            return "PostgreSQL protocol detected"
        return data.decode(errors="ignore").strip()

    def _guess_service(self, port: int):
        """Best-effort service name from the local OS service database."""
        try:
            return socket.getservbyport(port, "tcp")
        except OSError:
            return "unknown"

    def _is_likely_http_port(self, port: int) -> bool:
        """Recognize common HTTP alternate ports for banner probing."""
        return port in {
            80,
            443,
            8000,
            8008,
            8080,
            8081,
            8082,
            8083,
            8088,
            8443,
            8888,
            9000,
        }

    def _extract_server_version(self, banner: str):
        """Extract separate server and version hints from a protocol banner."""
        if not banner:
            return None, None
        value = banner.strip()

        direct_match = re.search(r"\b(OpenSSH|SSH|FTP|MySQL|Redis|PostgreSQL|Apache|nginx|Microsoft-IIS|lighttpd)/([A-Za-z0-9._+-]+)", value, re.IGNORECASE)
        if direct_match:
            return direct_match.group(1), direct_match.group(2)

        ssh_match = re.search(r"\bSSH-\d+(?:\.\d+)?-([A-Za-z0-9._+-]+)", value)
        if ssh_match:
            product = ssh_match.group(1)
            if "_" in product:
                server, version = product.split("_", 1)
                return server, version
            return product, None

        smtp_match = re.search(r"\b(?:ESMTP|SMTP)\s+([A-Za-z][A-Za-z0-9._-]+)(?:\s+([A-Za-z0-9._+-]+))?", value, re.IGNORECASE)
        if smtp_match:
            return smtp_match.group(1), smtp_match.group(2)

        if "PostgreSQL protocol detected" in value:
            return "PostgreSQL", None

        for part in banner.split("|"):
            key, separator, header_value = part.partition(":")
            if separator and key.strip().lower() == "server":
                value = header_value.strip()
                break

        match = re.search(r"([A-Za-z][A-Za-z0-9._-]+(?:/[A-Za-z0-9._+-]+)+)", value)
        if match:
            server_value = match.group(1)
            if "/" in server_value:
                server, version = server_value.split("/", 1)
                return server, version
            return server_value, None

        powered_by = None
        for part in banner.split("|"):
            key, separator, header_value = part.partition(":")
            if separator and key.strip().lower() == "x-powered-by":
                powered_by = header_value.strip()
                break
        if powered_by:
            powered_match = re.search(r"([A-Za-z][A-Za-z0-9._-]+)\s*/?\s*(\d+(?:\.\d+)+(?:[-+._A-Za-z0-9]*)?)?", powered_by)
            if powered_match:
                return powered_match.group(1), powered_match.group(2)

        first_line = value.splitlines()[0].strip()
        if not first_line:
            return None, None
        token = first_line.split()[0]
        version_match = re.search(r"\b(?:v)?(\d+(?:\.\d+)+(?:[-+._A-Za-z0-9]*)?)\b", first_line)
        version = version_match.group(1) if version_match else None
        return token, version

    def _parse_http_banner(self, data: bytes):
        """
        Parse HTTP response headers into a compact fingerprint string.
        """
        try:
            lines = data.decode(errors="ignore").split("\r\n")
            headers = {}
            for line in lines:
                if ":" not in line:
                    continue
                key, value = line.split(":", 1)
                headers[key.strip().lower()] = value.strip()

            fingerprints = []
            for key in ("server", "x-powered-by", "via", "x-cache"):
                value = headers.get(key)
                if value:
                    fingerprints.append(f"{key}: {value}")
            if fingerprints:
                return " | ".join(fingerprints)
            return lines[0].strip() if lines else None
        except Exception:
            return None

    def _create_scan_result(self, start_port: int, end_port: int) -> ScanResult:
        """
        Create scan result object from collected data.

        Args:
            start_port: Starting port number
            end_port: Ending port number

        Returns:
            ScanResult: Formatted scan results
        """
        total_ports = (end_port - start_port) + 1
        open_ports_count = len([r for r in self.results if r.is_open])

        return ScanResult(
            host=self.host,
            start_time=self.start_time,
            end_time=self.end_time,
            port_results=self.results,
            total_ports_scanned=total_ports,
            total_open_ports=open_ports_count
        )
