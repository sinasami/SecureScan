"""
SecureScan Logger Module

Provides comprehensive logging and audit trail functionality for compliance.
"""

import logging
import logging.handlers
import os
import sys
from datetime import datetime
from pathlib import Path
from typing import Optional
import json


class SecureScanLogger:
    """
    Centralized logging system for SecureScan.
    Maintains audit trail for compliance and debugging.
    """
    
    def __init__(self, 
                 log_level: str = "INFO",
                 log_file: str = "logs/securescan.log",
                 console_logging: bool = True,
                 rotate_logs: bool = True,
                 max_log_size: int = 10485760,
                 backup_count: int = 5):
        """
        Initialize the logger.
        
        Args:
            log_level: Logging level (DEBUG, INFO, WARNING, ERROR, CRITICAL)
            log_file: Path to log file
            console_logging: Enable console output
            rotate_logs: Enable log rotation
            max_log_size: Maximum log file size before rotation
            backup_count: Number of backup log files to keep
        """
        self.log_level = getattr(logging, log_level.upper(), logging.INFO)
        self.log_file = log_file
        self.console_logging = console_logging
        self.rotate_logs = rotate_logs
        self.max_log_size = max_log_size
        self.backup_count = backup_count
        
        # Create logs directory
        os.makedirs(os.path.dirname(log_file), exist_ok=True)
        
        # Setup logger
        self.logger = logging.getLogger("SecureScan")
        self.logger.setLevel(self.log_level)
        self.logger.handlers = []  # Clear existing handlers
        
        # Setup formatters
        self.standard_formatter = logging.Formatter(
            '%(asctime)s - %(name)s - %(levelname)s - %(message)s',
            datefmt='%Y-%m-%d %H:%M:%S'
        )
        
        self.detailed_formatter = logging.Formatter(
            '%(asctime)s - %(name)s - %(levelname)s - [%(filename)s:%(lineno)d] - %(message)s',
            datefmt='%Y-%m-%d %H:%M:%S'
        )
        
        # Add file handler
        self._setup_file_handler()
        
        # Add console handler
        if self.console_logging:
            self._setup_console_handler()
        
        self.logger.info("SecureScan Logger initialized")
    
    def _setup_file_handler(self):
        """Setup file handler with optional rotation."""
        if self.rotate_logs:
            handler = logging.handlers.RotatingFileHandler(
                self.log_file,
                maxBytes=self.max_log_size,
                backupCount=self.backup_count
            )
        else:
            handler = logging.FileHandler(self.log_file)
        
        handler.setLevel(self.log_level)
        handler.setFormatter(self.detailed_formatter)
        self.logger.addHandler(handler)
    
    def _setup_console_handler(self):
        """Setup console handler."""
        handler = logging.StreamHandler(sys.stdout)
        handler.setLevel(self.log_level)
        handler.setFormatter(self.standard_formatter)
        self.logger.addHandler(handler)
    
    def debug(self, message: str, extra: Optional[dict] = None):
        """Log debug message."""
        self._log(logging.DEBUG, message, extra)
    
    def info(self, message: str, extra: Optional[dict] = None):
        """Log info message."""
        self._log(logging.INFO, message, extra)
    
    def warning(self, message: str, extra: Optional[dict] = None):
        """Log warning message."""
        self._log(logging.WARNING, message, extra)
    
    def error(self, message: str, extra: Optional[dict] = None):
        """Log error message."""
        self._log(logging.ERROR, message, extra)
    
    def critical(self, message: str, extra: Optional[dict] = None):
        """Log critical message."""
        self._log(logging.CRITICAL, message, extra)
    
    def _log(self, level: int, message: str, extra: Optional[dict] = None):
        """Internal log method with optional extra data."""
        if extra:
            message = f"{message} | Extra: {json.dumps(extra)}"
        self.logger.log(level, message)
    
    def log_scan_start(self, target: str, scan_type: str):
        """Log scan start event."""
        self.info(f"Scan started", {
            "event": "scan_start",
            "target": target,
            "scan_type": scan_type,
            "timestamp": datetime.now().isoformat()
        })
    
    def log_scan_complete(self, target: str, scan_type: str, 
                         duration: float, findings: int):
        """Log scan completion event."""
        self.info(f"Scan completed", {
            "event": "scan_complete",
            "target": target,
            "scan_type": scan_type,
            "duration": duration,
            "findings": findings,
            "timestamp": datetime.now().isoformat()
        })
    
    def log_vulnerability_found(self, host: str, port: int, 
                                service: str, vulnerability: dict):
        """Log vulnerability discovery."""
        self.warning(f"Vulnerability found", {
            "event": "vulnerability_found",
            "host": host,
            "port": port,
            "service": service,
            "vulnerability": vulnerability,
            "timestamp": datetime.now().isoformat()
        })
    
    def log_error(self, error: Exception, context: str = ""):
        """Log error with context."""
        self.error(f"Error occurred", {
            "event": "error",
            "error_type": type(error).__name__,
            "error_message": str(error),
            "context": context,
            "timestamp": datetime.now().isoformat()
        })
    
    def log_audit(self, action: str, user: str, details: dict):
        """Log audit event for compliance."""
        self.info(f"Audit event", {
            "event": "audit",
            "action": action,
            "user": user,
            "details": details,
            "timestamp": datetime.now().isoformat()
        })
    
    def get_log_file_path(self) -> str:
        """Get current log file path."""
        return self.log_file
    
    def get_recent_logs(self, lines: int = 100) -> list:
        """Get recent log entries."""
        try:
            with open(self.log_file, 'r') as f:
                return f.readlines()[-lines:]
        except FileNotFoundError:
            return []
