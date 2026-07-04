from dataclasses import dataclass
from typing import List, Optional
from datetime import datetime


@dataclass
class PortResult:
    """Data model for individual port scan result."""
    
    host: str
    port: int
    is_open: bool
    service: Optional[str] = None
    banner: Optional[str] = None
    server: Optional[str] = None
    version: Optional[str] = None
    scan_time: Optional[float] = None


@dataclass
class ScanResult:
    """Data model for complete scan result."""
    
    host: str
    start_time: datetime
    end_time: datetime
    port_results: List[PortResult]
    total_ports_scanned: int
    total_open_ports: int
    
    @property
    def duration(self) -> float:
        """Calculate scan duration in seconds."""
        return (self.end_time - self.start_time).total_seconds()
    
    @property
    def open_ports(self) -> List[int]:
        """Return list of open port numbers."""
        return [result.port for result in self.port_results if result.is_open]

    @property
    def open_port_details(self) -> List[dict]:
        """Return details for open ports suitable for UI/report rendering."""
        return [
            {
                "port": result.port,
                "service": result.service or "unknown",
                "server": result.server or "Not disclosed",
                "version": result.version or "Not disclosed",
            }
            for result in self.port_results
            if result.is_open
        ]
