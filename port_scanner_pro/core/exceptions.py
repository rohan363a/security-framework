class PortScannerException(Exception):
    """Base exception for port scanner."""
    pass


class InvalidHostException(PortScannerException):
    """Raised when host is invalid."""
    pass


class InvalidPortRangeException(PortScannerException):
    """Raised when port range is invalid."""
    pass


class ScanTimeoutException(PortScannerException):
    """Raised when scan times out."""
    pass