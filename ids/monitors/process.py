"""
Process Monitor for the Ubuntu HIDS.
Natively parses the Linux /proc filesystem to detect malicious running processes.
"""

import asyncio
import logging
import os
import re
from typing import Any, Dict

from ids.plugins.base import BaseMonitor
from ids.engine.dispatcher import EventDispatcher
from ids.models.events import Severity

logger = logging.getLogger(__name__)

# Signatures for malicious process command lines and paths
PROCESS_SIGNATURES = [
    {
        "type": "REVERSE_SHELL",
        "severity": Severity.CRITICAL,
        "pattern": re.compile(r"(bash\s+-i|nc\s+.*-e\s+/bin/|/dev/tcp/|python.*import\s+pty)"),
        "description": "Reverse shell payload detected in process command line"
    },
    {
        "type": "CRYPTO_MINER",
        "severity": Severity.HIGH,
        "pattern": re.compile(r"(xmrig|cpuminer|stratum\+tcp|minerd)"),
        "description": "Cryptocurrency miner detected"
    },
    {
        "type": "SUSPICIOUS_PATH",
        "severity": Severity.HIGH,
        "pattern": re.compile(r"^(/tmp/|/dev/shm/|/var/tmp/)\.?[a-zA-Z0-9_-]+$"),
        "description": "Process executing from a suspicious temporary directory"
    }
]

class ProcessMonitor(BaseMonitor):
    """
    Scans running processes via /proc for malicious behavior.
    """

    def __init__(self, dispatcher: EventDispatcher, config: dict[str, Any] | None = None) -> None:
        super().__init__(dispatcher, config)
        self.interval = self.config.get("interval", 5.0)  # Scan every 5 seconds
        self._scan_task: asyncio.Task | None = None
        
        # Cache to track processes we've already alerted on, preventing spam
        self.alerted_pids: set[int] = set()

    def _scan_proc_fs_sync(self) -> list[dict[str, Any]]:
        """
        Synchronously iterates over /proc to gather process metadata.
        """
        processes = []
        try:
            # /proc contains folders named with process IDs (numbers)
            pids = [pid for pid in os.listdir('/proc') if pid.isdigit()]
        except FileNotFoundError:
            return processes

        for pid in pids:
            try:
                proc_dir = f"/proc/{pid}"
                
                # 1. Get the command line arguments
                with open(f"{proc_dir}/cmdline", "r", encoding="utf-8") as f:
                    # Linux stores cmdline arguments separated by null bytes
                    cmdline = f.read().replace('\x00', ' ').strip()
                
                # 2. Get the executable path (where the binary lives)
                try:
                    exe_path = os.readlink(f"{proc_dir}/exe")
                except (PermissionError, FileNotFoundError, OSError):
                    exe_path = ""
                
                # 3. Get process name
                with open(f"{proc_dir}/comm", "r", encoding="utf-8") as f:
                    name = f.read().strip()
                
                processes.append({
                    "pid": int(pid),
                    "name": name,
                    "cmdline": cmdline,
                    "exe": exe_path
                })
                
            except (PermissionError, FileNotFoundError, ProcessLookupError):
                # Process died while we were reading it, or we lack root privileges. Skip it.
                continue
                
        return processes

    async def _analyze_processes(self) -> None:
        """
        Main loop: Fetches processes and matches them against signatures.
        """
        while self.is_running:
            # Offload /proc parsing to a background thread
            processes = await asyncio.to_thread(self._scan_proc_fs_sync)
            current_pids = set()
            
            for proc in processes:
                pid = proc["pid"]
                current_pids.add(pid)
                
                # Skip if we already alerted on this specific PID
                if pid in self.alerted_pids:
                    continue
                
                # Check signatures
                matched = False
                for sig in PROCESS_SIGNATURES:
                    # Check both cmdline and executable path
                    if sig["pattern"].search(proc["cmdline"]) or sig["pattern"].search(proc["exe"]):
                        await self.emit_event(
                            event_type=sig["type"],
                            details=f"{sig['description']} | Name: {proc['name']} | CMD: {proc['cmdline'][:100]} | EXE: {proc['exe']}",
                            severity=sig["severity"],
                            pid=pid,
                            process=proc["name"]
                        )
                        self.alerted_pids.add(pid)
                        matched = True
                        break
            
            # Clean up cache: Remove PIDs that have terminated
            self.alerted_pids.intersection_update(current_pids)
            
            await asyncio.sleep(self.interval)

    async def start(self) -> None:
        """Starts the process scanning loop."""
        self.is_running = True
        self._scan_task = asyncio.create_task(self._analyze_processes())
        logger.info("Process Monitor started.")

    async def stop(self) -> None:
        """Stops the process scanning loop cleanly."""
        self.is_running = False
        if self._scan_task:
            self._scan_task.cancel()
            try:
                await self._scan_task
            except asyncio.CancelledError:
                pass
        logger.info("Process Monitor stopped.")