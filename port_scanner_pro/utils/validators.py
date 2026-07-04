import socket
from typing import Tuple
from port_scanner_pro.core.exceptions import InvalidHostException, InvalidPortRangeException


class InputValidator:
    """Validates user inputs for port scanner."""
    
    @staticmethod
    def validate_host(host: str) -> str:
        """
        Validate and resolve hostname to IP address.
        
        Args:
            host: Hostname or IP address
            
        Returns:
            str: Resolved IP address
            
        Raises:
            InvalidHostException: If host cannot be resolved
        """
        try:
            ip_address = socket.gethostbyname(host)
            return ip_address
        except socket.gaierror as e:
            raise InvalidHostException(f"Cannot resolve host '{host}': {str(e)}")
        except socket.error as e:
            raise InvalidHostException(f"Socket error for host '{host}': {str(e)}")
    
    @staticmethod
    def validate_port_range(start_port: int, end_port: int) -> Tuple[int, int]:
        """
        Validate port range.
        
        Args:
            start_port: Starting port number
            end_port: Ending port number
            
        Returns:
            Tuple[int, int]: Validated port range
            
        Raises:
            InvalidPortRangeException: If port range is invalid
        """
        if not (1 <= start_port <= 65535):
            raise InvalidPortRangeException(f"Start port {start_port} out of range (1-65535)")
        
        if not (1 <= end_port <= 65535):
            raise InvalidPortRangeException(f"End port {end_port} out of range (1-65535)")
        
        if start_port > end_port:
            raise InvalidPortRangeException(f"Start port {start_port} cannot be greater than end port {end_port}")

        return start_port, end_port
