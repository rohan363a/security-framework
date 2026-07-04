import logging
import sys
from pathlib import Path
from datetime import datetime


class Logger:
    """
    Centralized logging system for the port scanner.
    Logs to both file and console with appropriate formatting.
    """
    
    _instance = None
    
    def __new__(cls):
        if cls._instance is None:
            cls._instance = super(Logger, cls).__new__(cls)
        return cls._instance
    
    def __init__(self):
        if not hasattr(self, 'initialized'):
            self.logs_dir = Path('logs')
            self.logs_dir.mkdir(exist_ok=True)
            self._setup_logger()
            self.initialized = True
    

    def _setup_logger(self):
        """Configure logger with file and console handlers."""
        self.logger = logging.getLogger('PortScanner')
        self.logger.setLevel(logging.DEBUG)

        if self.logger.handlers:
            return

        # File handler
        log_file = self.logs_dir / f"scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"
        file_handler = logging.FileHandler(log_file)
        file_handler.setLevel(logging.DEBUG)

        # Console handler
        console_handler = logging.StreamHandler(sys.stdout)
        console_handler.setLevel(logging.INFO)

        # Formatter
        formatter = logging.Formatter(
            '%(asctime)s - %(name)s - %(levelname)s - %(message)s',
            datefmt='%Y-%m-%d %H:%M:%S'
        )

        file_handler.setFormatter(formatter)
        console_handler.setFormatter(formatter)

        self.logger.addHandler(file_handler)
        self.logger.addHandler(console_handler)
    
    def get_logger(self):
        """Return the configured logger instance."""
        return self.logger


logger_instance = Logger().get_logger()
