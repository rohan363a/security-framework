from pydantic import BaseModel, Field
from typing import Optional


class ScannerConfig(BaseModel):
    """Configuration model for port scanner."""
    
    # Threading
    num_threads: int = Field(default=100, ge=1, le=500)
    
    # Timeout settings (seconds)
    connection_timeout: float = Field(default=1.0, gt=0)
    
    # Port scanning
    start_port: int = Field(default=1, ge=1)
    end_port: int = Field(default=65535, le=65535)
    
    # Behavior
    show_closed_ports: bool = False
    timeout_per_port: float = Field(default=0.5, gt=0)
    
    class Config:
        validate_assignment = True


# Default configuration
DEFAULT_CONFIG = ScannerConfig()