"""
USB Monitor for the Ubuntu HIDS.
Streams the kernel ring buffer (dmesg) to detect unauthorized USB devices,
such as Mass Storage devices and rogue keyboards (Rubber Duckies).
"""

import asyncio
import logging
import re
from typing import Any

from ids.plugins.base import BaseMonitor
from ids.engine.dispatcher import EventDispatcher
from ids.models.events import Severity

logger = logging.getLogger(__name__)

# Signatures for parsing kernel USB events
USB_SIGNATURES = [
    {
        "type": "USB_KEYBOARD_DETECTED",
        "severity": Severity.HIGH,
        "pattern": re.compile(r"input:\s+(?P<device>.*?Keyboard.*?)\s+as\s+/devices/.*usb"),
        "description": "USB Keyboard plugged in (Potential BadUSB/Rubber Ducky)"
    },
    {
        "type": "USB_STORAGE_DETECTED",
        "severity": Severity.MEDIUM,
        "pattern": re.compile(r"usb-storage.*:\s+USB Mass Storage device detected"),
        "description": "USB Mass Storage device inserted"
    },
    {
        "type": "USB_REMOVED",
        "severity": Severity.INFO,
        "pattern": re.compile(r"usb\s+(?P<port>\d+-\d+):\s+USB disconnect,\s+device number\s+(?P<devnum>\d+)"),
        "description": "USB device disconnected"
    },
    {
        "type": "USB_INSERTED",
        "severity": Severity.INFO,
        "pattern": re.compile(r"usb\s+(?P<port>\d+-\d+):\s+New USB device found,\s+idVendor=(?P<vendor>[a-f0-9]+),\s+idProduct=(?P<product>[a-f0-9]+)"),
        "description": "New USB device inserted"
    }
]

class USBMonitor(BaseMonitor):
    """
    Monitors kernel logs via dmesg to track physical USB events.
    """

    def __init__(self, dispatcher: EventDispatcher, config: dict[str, Any] | None = None) -> None:
        super().__init__(dispatcher, config)
        self._process: asyncio.subprocess.Process | None = None
        self._monitor_task: asyncio.Task | None = None

    async def _stream_dmesg(self) -> None:
        """
        Spawns dmesg in follow mode and streams the output asynchronously.
        """
        try:
            # dmesg --follow outputs new kernel messages as they happen
            self._process = await asyncio.create_subprocess_exec(
                "dmesg", "--follow",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            
            logger.info("Started streaming kernel ring buffer for USB events.")

            if self._process.stdout is None:
                return

            while self.is_running and not self._process.stdout.at_eof():
                line_bytes = await self._process.stdout.readline()
                if not line_bytes:
                    continue
                
                line = line_bytes.decode('utf-8', errors='replace').strip()
                await self._analyze_line(line)
                
        except Exception as e:
            logger.error(f"Error streaming dmesg: {e}")

    async def _analyze_line(self, line: str) -> None:
        """Parses a single dmesg line against USB signatures."""
        # Fast exit if the line doesn't mention usb or input to save CPU
        lower_line = line.lower()
        if "usb" not in lower_line and "input" not in lower_line:
            return

        for sig in USB_SIGNATURES:
            match = sig["pattern"].search(line)
            if match:
                extracted_data = match.groupdict()
                
                details = sig["description"]
                
                # Append extracted context if available
                if "device" in extracted_data:
                    details += f" | Device: {extracted_data['device']}"
                if "vendor" in extracted_data and "product" in extracted_data:
                    details += f" | VendorID: {extracted_data['vendor']} ProductID: {extracted_data['product']}"
                    
                await self.emit_event(
                    event_type=sig["type"],
                    details=details,
                    severity=sig["severity"]
                )
                # An insertion event might trigger both INSERTED and STORAGE. 
                # We do NOT break here so we can catch both.

    async def start(self) -> None:
        """Starts the USB monitoring loop."""
        self.is_running = True
        self._monitor_task = asyncio.create_task(self._stream_dmesg())
        logger.info("USB Monitor started.")

    async def stop(self) -> None:
        """Stops the dmesg subprocess and monitoring task cleanly."""
        self.is_running = False
        
        if self._process and self._process.returncode is None:
            self._process.terminate()
            
        if self._monitor_task:
            self._monitor_task.cancel()
            try:
                await self._monitor_task
            except asyncio.CancelledError:
                pass
                
        logger.info("USB Monitor stopped.")