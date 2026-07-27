"""
Log Monitor for the Ubuntu HIDS.
Asynchronously tails system log files and detects security events via Regex signatures.
"""

import asyncio
import logging
import re
from typing import Any, Dict

from ids.plugins.base import BaseMonitor
from ids.engine.dispatcher import EventDispatcher
from ids.models.events import Severity

logger = logging.getLogger(__name__)

# Pre-compile regex signatures for maximum performance
SIGNATURES = [
    {
        "type": "SSH_AUTH_FAIL",
        "severity": Severity.HIGH,
        "pattern": re.compile(r"Failed password for (invalid user )?(?P<user>\S+) from (?P<ip>\S+)"),
        "description": "Failed SSH login attempt"
    },
    {
        "type": "SUDO_AUTH_FAIL",
        "severity": Severity.HIGH,
        "pattern": re.compile(r"pam_unix\(sudo:auth\):\s+authentication failure;.*user=(?P<user>\S+)"),
        "description": "Sudo authentication failure"
    },
    {
        "type": "PASSWORD_CHECK_FAIL",
        "severity": Severity.MEDIUM,
        "pattern": re.compile(r"unix_chkpwd.*password check failed for user \((?P<user>\S+)\)"),
        "description": "Local password check failed"
    },
    {
        "type": "SSH_AUTH_FAIL",
        "severity": Severity.HIGH,
        "pattern": re.compile(r"Failed password for (invalid user )?(?P<user>\S+) from (?P<ip>\S+)"),
        "description": "Failed SSH login attempt"
    },
    {
        "type": "ROOT_LOGIN",
        "severity": Severity.CRITICAL,
        "pattern": re.compile(r"Accepted \w+ for root from (?P<ip>\S+)"),
        "description": "Successful SSH login as root"
    },
    {
        "type": "SUDO_ABUSE",
        "severity": Severity.HIGH,
        "pattern": re.compile(r"sudo:\s+(?P<user>\S+) : user NOT in sudoers"),
        "description": "Unauthorized user attempted to execute sudo command"
    },
    {
        "type": "USER_CREATED",
        "severity": Severity.LOW,
        "pattern": re.compile(r"useradd.*new user: name=(?P<user>[^,]+)"),
        "description": "New system user created"
    },
    {
        "type": "USER_DELETED",
        "severity": Severity.MEDIUM,
        "pattern": re.compile(r"userdel.*delete user '(?P<user>[^']+)'"),
        "description": "System user deleted"
    },
    {
        "type": "SERVICE_CRASH",
        "severity": Severity.MEDIUM,
        "pattern": re.compile(r"(?P<process>\S+)\.service: Failed with result"),
        "description": "Systemd service crashed"
    }
]


class LogMonitor(BaseMonitor):
    """
    Monitors specified log files in real-time for security events.
    """

    def __init__(self, dispatcher: EventDispatcher, config: dict[str, Any] | None = None) -> None:
        super().__init__(dispatcher, config)
        
        # Default logs to monitor if none are provided in config
        self.log_files = self.config.get("log_files", [
            "/var/log/auth.log",
            "/var/log/syslog"
        ])
        
        self._tasks: list[asyncio.Task] = []
        self._processes: list[asyncio.subprocess.Process] = []

    async def _tail_file(self, filepath: str) -> None:
        """
        Spawns a tail -F process for a specific file and parses its output asynchronously.
        """
        try:
            # Create async subprocess
            process = await asyncio.create_subprocess_exec(
                "tail", "-F", filepath,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            self._processes.append(process)
            
            logger.info(f"Started monitoring log file: {filepath}")

            if process.stdout is None:
                return

            # Read line by line indefinitely
            while self.is_running and not process.stdout.at_eof():
                line_bytes = await process.stdout.readline()
                if not line_bytes:
                    continue
                
                line = line_bytes.decode('utf-8', errors='replace').strip()
                await self._analyze_line(line, filepath)
                
        except Exception as e:
            logger.error(f"Error monitoring {filepath}: {e}")

    async def _analyze_line(self, line: str, source_file: str) -> None:
        """Checks a single log line against all signatures."""
        for sig in SIGNATURES:
            match = sig["pattern"].search(line)
            if match:
                extracted_data = match.groupdict()
                user = extracted_data.get("user")
                ip = extracted_data.get("ip")
                
                details = f"{sig['description']} - Source: {source_file}"
                if ip:
                    details += f" | IP: {ip}"
                
                # Use the BaseMonitor helper to dispatch the event instantly
                await self.emit_event(
                    event_type=sig["type"],
                    details=details,
                    severity=sig["severity"],
                    user=user,
                    process=extracted_data.get("process")
                )
                break  # Stop checking other signatures if one matches

    async def start(self) -> None:
        """Starts tailing all configured log files."""
        self.is_running = True
        for log_file in self.log_files:
            task = asyncio.create_task(self._tail_file(log_file))
            self._tasks.append(task)
            
    async def stop(self) -> None:
        """Cleans up processes and tasks."""
        self.is_running = False
        
        # Terminate tail processes
        for process in self._processes:
            if process.returncode is None:
                process.terminate()
                
        # Cancel async tasks
        for task in self._tasks:
            task.cancel()
            
        await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks.clear()
        self._processes.clear()
        logger.info("LogMonitor stopped successfully.")