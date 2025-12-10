"""
Logging utilities for React2Shell scanner
"""

import sys
import re
from datetime import datetime
from typing import Optional


class LogWriter:
    """Tee-style writer that outputs to both console and log file"""
    
    def __init__(self, log_file: Optional[str] = None):
        """
        Initialize log writer
        
        Args:
            log_file: Optional path to log file
        """
        self.terminal = sys.stdout
        self.log_file = None
        if log_file:
            self.log_file = open(log_file, 'a', encoding='utf-8')
            # Write session header
            self.log_file.write(f"\n{'='*60}\n")
            self.log_file.write(f"React2Shell Scanner Session - {datetime.now().isoformat()}\n")
            self.log_file.write(f"{'='*60}\n\n")
            self.log_file.flush()

    def write(self, message: str) -> None:
        """Write message to both terminal and log file"""
        self.terminal.write(message)
        if self.log_file:
            # Strip ANSI color codes for log file
            clean_message = re.sub(r'\033\[[0-9;]*m', '', message)
            self.log_file.write(clean_message)
            self.log_file.flush()

    def flush(self) -> None:
        """Flush both terminal and log file"""
        self.terminal.flush()
        if self.log_file:
            self.log_file.flush()

    def close(self) -> None:
        """Close log file with session footer and restore sys.stdout"""
        if self.log_file:
            self.log_file.write(f"\n{'='*60}\n")
            self.log_file.write(f"Session ended - {datetime.now().isoformat()}\n")
            self.log_file.write(f"{'='*60}\n")
            self.log_file.close()
            self.log_file = None

        # Restore original stdout
        if sys.stdout is self:
            sys.stdout = self.terminal

    def __enter__(self) -> 'LogWriter':
        """Context manager entry"""
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        """Context manager exit - ensures cleanup"""
        self.close()


def setup_logging(log_file: Optional[str] = None) -> LogWriter:
    """
    Setup logging with optional file output
    
    Args:
        log_file: Optional path to log file
        
    Returns:
        LogWriter instance
    """
    writer = LogWriter(log_file)
    sys.stdout = writer
    return writer

