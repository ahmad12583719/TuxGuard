"""
File Integrity Monitor (FIM) for the Ubuntu HIDS.
Uses SHA-256 hashing to detect unauthorized modifications to critical system files.
"""

import asyncio
import hashlib
import logging
import os
from pathlib import Path
from typing import Any

from ids.plugins.base import BaseMonitor
from ids.engine.dispatcher import EventDispatcher
from ids.models.events import Severity

logger = logging.getLogger(__name__)


class FileIntegrityMonitor(BaseMonitor):
    """
    Monitors critical files and directories for creation, modification, and deletion.
    """

    def __init__(self, dispatcher: EventDispatcher, config: dict[str, Any] | None = None) -> None:
        super().__init__(dispatcher, config)
        
        # Paths to monitor (files or directories)
        raw_paths = self.config.get("paths", [
            "/etc/passwd",
            "/etc/shadow",
            "/etc/group",
            "/etc/sudoers",
            "/etc/ssh/"
        ])
        self.monitored_paths = [Path(p) for p in raw_paths]
        
        # Scan frequency in seconds
        self.interval = self.config.get("interval", 60)
        
        # Stores the state: {filepath: sha256_hash}
        self.baseline: dict[str, str] = {}
        self._scan_task: asyncio.Task | None = None

    def _calculate_hash_sync(self, filepath: Path) -> str | None:
        """
        Synchronous method to calculate the SHA-256 hash of a single file.
        Reads in chunks to prevent high memory usage.
        """
        try:
            # Skip symlinks to prevent infinite loops or escaping the monitored scope
            if not filepath.is_file() or filepath.is_symlink():
                return None
                
            sha256_hash = hashlib.sha256()
            with open(filepath, "rb") as f:
                for byte_block in iter(lambda: f.read(4096), b""):
                    sha256_hash.update(byte_block)
            return sha256_hash.hexdigest()
            
        except PermissionError:
            logger.debug(f"FIM lacks permission to read: {filepath}")
            return None
        except FileNotFoundError:
            return None
        except Exception as e:
            logger.error(f"FIM encountered error hashing {filepath}: {e}")
            return None

    def _scan_paths_sync(self) -> dict[str, str]:
        """
        Synchronous method to recursively scan all monitored paths and hash files.
        """
        current_state: dict[str, str] = {}
        
        for path in self.monitored_paths:
            if not path.exists():
                continue
                
            if path.is_file():
                file_hash = self._calculate_hash_sync(path)
                if file_hash:
                    current_state[str(path)] = file_hash
                    
            elif path.is_dir():
                for root, _, files in os.walk(path):
                    for file in files:
                        filepath = Path(root) / file
                        file_hash = self._calculate_hash_sync(filepath)
                        if file_hash:
                            current_state[str(filepath)] = file_hash
                            
        return current_state

    async def _scan_loop(self) -> None:
        """
        Continuous async loop that orchestrates the threading and delta comparisons.
        """
        # 1. Establish initial baseline
        logger.info("FIM building initial baseline... This may take a moment.")
        self.baseline = await asyncio.to_thread(self._scan_paths_sync)
        logger.info(f"FIM baseline established with {len(self.baseline)} files.")
        
        while self.is_running:
            # Sleep first, then scan
            await asyncio.sleep(self.interval)
            
            # Offload heavy I/O and hashing to thread
            current_state = await asyncio.to_thread(self._scan_paths_sync)
            
            # 2. Check for modifications and deletions (Exists in baseline, but changed or missing)
            for filepath, old_hash in self.baseline.items():
                if filepath not in current_state:
                    await self.emit_event(
                        event_type="FIM_DELETED",
                        details=f"Critical file deleted: {filepath}",
                        severity=Severity.HIGH
                    )
                elif current_state[filepath] != old_hash:
                    await self.emit_event(
                        event_type="FIM_MODIFIED",
                        details=f"Critical file modified: {filepath}",
                        severity=Severity.CRITICAL
                    )
                    
            # 3. Check for creations (Exists in current state, but not in baseline)
            for filepath in current_state.keys():
                if filepath not in self.baseline:
                    await self.emit_event(
                        event_type="FIM_CREATED",
                        details=f"New file created in monitored directory: {filepath}",
                        severity=Severity.MEDIUM
                    )
                    
            # 4. Update baseline for next iteration
            self.baseline = current_state

    async def start(self) -> None:
        """Starts the FIM background scanning task."""
        self.is_running = True
        self._scan_task = asyncio.create_task(self._scan_loop())
        logger.info("File Integrity Monitor started.")

    async def stop(self) -> None:
        """Stops the FIM cleanly."""
        self.is_running = False
        if self._scan_task:
            self._scan_task.cancel()
            try:
                await self._scan_task
            except asyncio.CancelledError:
                pass
        logger.info("File Integrity Monitor stopped.")