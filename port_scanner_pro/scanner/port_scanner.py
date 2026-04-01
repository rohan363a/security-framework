import socket
from threading import Thread, Lock
from queue import Queue
from datetime import datetime
from typing import List
from core.logger import logger_instance
from config.settings import ScannerConfig
from scanner.models import PortResult, ScanResult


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
    
    def scan(self, host: str, start_port: int, end_port: int) -> ScanResult:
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
        self.results = []
        self.start_time = datetime.now()
        
        logger_instance.info(f"Starting port scan on {host} ({start_port}-{end_port})")
        logger_instance.info(f"Using {self.config.num_threads} threads with {self.config.connection_timeout}s timeout")
        
        # Populate queue with port numbers
        for port in range(start_port, end_port + 1):
            self.port_queue.put(port)
        
        # Start worker threads
        threads = []
        for _ in range(self.config.num_threads):
            thread = Thread(target=self._worker, daemon=True)
            thread.start()
            threads.append(thread)
        
        # Wait for all ports to be scanned
        self.port_queue.join()
        self.end_time = datetime.now()
        
        logger_instance.info(f"Scan completed in {self.end_time - self.start_time}")
        
        # Create and return scan result
        return self._create_scan_result(start_port, end_port)
    
    def _worker(self):
        """Worker thread that processes ports from queue."""
        while True:
            port = self.port_queue.get()
            try:
                self._scan_port(port)
            except Exception as e:
                logger_instance.error(f"Error scanning port {port}: {str(e)}")
            finally:
                self.port_queue.task_done()
    
    def _scan_port(self, port: int):
        """
        Scan a single port on the target host.
        
        Args:
            port: Port number to scan
        """
        try:
            socket_obj = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            socket_obj.settimeout(self.config.connection_timeout)
            
            result = socket_obj.connect_ex((self.host, port))
            
            is_open = result == 0
            
            if is_open:
                logger_instance.info(f"✓ Port {port} is OPEN")
                port_result = PortResult(
                    host=self.host,
                    port=port,
                    is_open=True
                )
                
                with self.results_lock:
                    self.results.append(port_result)
            elif self.config.show_closed_ports:
                logger_instance.debug(f"✗ Port {port} is closed")
            
            socket_obj.close()
            
        except socket.timeout:
            logger_instance.debug(f"Port {port}: Timeout")
        except Exception as e:
            logger_instance.error(f"Port {port}: {str(e)}")
    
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