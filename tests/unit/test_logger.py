"""
Unit tests for LogWriter
"""

import sys
import os
import tempfile
import pytest
from src.utils.logger import LogWriter, setup_logging


class TestLogWriter:
    """Tests for LogWriter class"""

    def test_init_without_file(self):
        """Test LogWriter initializes without log file"""
        writer = LogWriter()
        assert writer.log_file is None
        assert writer.terminal is not None

    def test_init_with_file(self):
        """Test LogWriter initializes with log file"""
        with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.log') as f:
            temp_path = f.name

        try:
            writer = LogWriter(log_file=temp_path)
            assert writer.log_file is not None
            writer.close()

            # Check file was created with header
            with open(temp_path, 'r') as f:
                content = f.read()
            assert 'React2Shell Scanner Session' in content
        finally:
            os.unlink(temp_path)

    def test_write_to_terminal_only(self):
        """Test write outputs to terminal when no log file"""
        import io
        old_stdout = sys.stdout
        sys.stdout = io.StringIO()

        try:
            writer = LogWriter()
            writer.terminal = sys.stdout
            writer.write("test message")

            output = sys.stdout.getvalue()
            assert "test message" in output
        finally:
            sys.stdout = old_stdout

    def test_write_strips_ansi_for_file(self):
        """Test ANSI codes are stripped when writing to log file"""
        with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.log') as f:
            temp_path = f.name

        try:
            writer = LogWriter(log_file=temp_path)
            # Write message with ANSI color codes
            writer.write("\033[31mRed text\033[0m")
            writer.close()

            with open(temp_path, 'r') as f:
                content = f.read()

            # ANSI codes should be stripped
            assert '\033[31m' not in content
            assert '\033[0m' not in content
            assert 'Red text' in content
        finally:
            os.unlink(temp_path)

    def test_close_restores_stdout(self):
        """Test close restores original sys.stdout"""
        with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.log') as f:
            temp_path = f.name

        original_stdout = sys.stdout

        try:
            writer = LogWriter(log_file=temp_path)
            sys.stdout = writer

            writer.close()

            assert sys.stdout is original_stdout
        finally:
            sys.stdout = original_stdout
            if os.path.exists(temp_path):
                os.unlink(temp_path)

    def test_close_writes_footer(self):
        """Test close writes session footer"""
        with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.log') as f:
            temp_path = f.name

        try:
            writer = LogWriter(log_file=temp_path)
            writer.close()

            with open(temp_path, 'r') as f:
                content = f.read()

            assert 'Session ended' in content
        finally:
            os.unlink(temp_path)

    def test_context_manager(self):
        """Test LogWriter works as context manager"""
        with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.log') as f:
            temp_path = f.name

        original_stdout = sys.stdout

        try:
            with LogWriter(log_file=temp_path) as writer:
                sys.stdout = writer
                writer.write("context manager test")

            # After exiting context, file should be closed
            with open(temp_path, 'r') as f:
                content = f.read()
            assert 'context manager test' in content
        finally:
            sys.stdout = original_stdout
            if os.path.exists(temp_path):
                os.unlink(temp_path)

    def test_flush(self):
        """Test flush doesn't raise exceptions"""
        writer = LogWriter()
        # Should not raise
        writer.flush()

    def test_flush_with_file(self):
        """Test flush with log file doesn't raise exceptions"""
        with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.log') as f:
            temp_path = f.name

        try:
            writer = LogWriter(log_file=temp_path)
            writer.write("test")
            # Should not raise
            writer.flush()
            writer.close()
        finally:
            os.unlink(temp_path)


class TestSetupLogging:
    """Tests for setup_logging function"""

    def test_setup_logging_returns_writer(self):
        """Test setup_logging returns LogWriter instance"""
        original_stdout = sys.stdout

        try:
            writer = setup_logging()
            assert isinstance(writer, LogWriter)
            assert sys.stdout is writer
        finally:
            sys.stdout = original_stdout

    def test_setup_logging_with_file(self):
        """Test setup_logging with log file"""
        with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.log') as f:
            temp_path = f.name

        original_stdout = sys.stdout

        try:
            writer = setup_logging(log_file=temp_path)
            assert writer.log_file is not None
            writer.close()
        finally:
            sys.stdout = original_stdout
            if os.path.exists(temp_path):
                os.unlink(temp_path)
