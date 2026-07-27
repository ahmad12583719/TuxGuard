"""
Network Monitor for the Ubuntu HIDS.
Parses /proc/net/tcp to detect reverse shells, backdoors, and suspicious connections.
"""

import asyncio
import logging
import os
import socket
import struct
from typing import Any

from ids.plugins.base import BaseMonitor
from ids.engine.dispatcher import EventDispatcher
from ids.models.events import Severity

logger = logging.getLogger(__name__)

# Common malware/backdoor ports
SUSPICIOUS_PORTS = {4444, 4445, 1337, 31337, 666, 6667}

class NetworkMonitor(BaseMonitor):
    """
    Monitors active network connections and correlates them to processes.
    """

    def __init__(self, dispatcher: EventDispatcher, config: dict[str, Any] | None = None) -> None:
        super().__init__(dispatcher, config)
        self.interval = self.config.get("interval", 5.0)
        self._scan_task: asyncio.Task | None = None
        self.alerted_connections: set[str] = set()

    def _hex_to_ip(self, hex_ip: str) -> str:
        """Converts Linux kernel hex IP format to standard dotted decimal string."""
        try:
            # The kernel stores IPs in little-endian hex
            ip_int = int(hex_ip, 16)
            return socket.inet_ntoa(struct.pack("<L", ip_int))
        except Exception:
            return "0.0.0.0"

    def _hex_to_port(self, hex_port: str) -> int:
        """Converts Linux kernel hex port format to integer."""
        try:
            return int(hex_port, 16)
        except ValueError:
            return 0

    def _map_sockets_to_pids(self) -> dict[str, dict[str, str | int]]:
        """
        Scans /proc/[pid]/fd to map socket inodes to process IDs and names.
        Returns: { 'inode_string': {'pid': 1234, 'name': 'bash'} }
        """
        inode_map = {}
        try:
            pids = [pid for pid in os.listdir('/proc') if pid.isdigit()]
        except FileNotFoundError:
            return inode_map

        for pid in pids:
            fd_dir = f"/proc/{pid}/fd"
            try:
                # Read process name
                with open(f"/proc/{pid}/comm", "r", encoding="utf-8") as f:
                    proc_name = f.read().strip()

                # Iterate file descriptors
                for fd in os.listdir(fd_dir):
                    link = os.readlink(f"{fd_dir}/{fd}")
                    if link.startswith("socket:["):
                        # Extract the inode number from "socket:[123456]"
                        inode = link[8:-1]
                        inode_map[inode] = {"pid": int(pid), "name": proc_name}
            except (PermissionError, FileNotFoundError, ProcessLookupError):
                continue
                
        return inode_map

    def _scan_tcp_sync(self) -> list[dict[str, Any]]:
        """
        Synchronously parses /proc/net/tcp and correlates with process data.
        """
        connections = []
        try:
            inode_to_proc = self._map_sockets_to_pids()
            
            with open("/proc/net/tcp", "r") as f:
                lines = f.readlines()[1:] # Skip header
                
            for line in lines:
                parts = line.strip().split()
                if len(parts) < 10:
                    continue
                    
                local_hex, remote_hex = parts[1], parts[2]
                state_hex, inode = parts[3], parts[9]
                
                # Connection States: 0A = LISTEN, 01 = ESTABLISHED
                if state_hex not in ["0A", "01"]:
                    continue
                    
                local_ip = self._hex_to_ip(local_hex.split(':')[0])
                local_port = self._hex_to_port(local_hex.split(':')[1])
                remote_ip = self._hex_to_ip(remote_hex.split(':')[0])
                remote_port = self._hex_to_port(remote_hex.split(':')[1])
                
                proc_info = inode_to_proc.get(inode, {"pid": None, "name": "unknown"})
                
                connections.append({
                    "state": "LISTEN" if state_hex == "0A" else "ESTABLISHED",
                    "local": f"{local_ip}:{local_port}",
                    "remote": f"{remote_ip}:{remote_port}",
                    "remote_port": remote_port,
                    "local_port": local_port,
                    "pid": proc_info["pid"],
                    "process": proc_info["name"]
                })
        except Exception as e:
            logger.error(f"Error parsing /proc/net/tcp: {e}")
            
        return connections

    async def _analyze_network(self) -> None:
        """Main evaluation loop for network connections."""
        while self.is_running:
            connections = await asyncio.to_thread(self._scan_tcp_sync)
            current_connection_ids = set()
            
            for conn in connections:
                # Create a unique ID for this connection instance to prevent spam
                conn_id = f"{conn['pid']}-{conn['local']}-{conn['remote']}"
                current_connection_ids.add(conn_id)
                
                if conn_id in self.alerted_connections:
                    continue

                # Rule 1: Reverse Shell Detection (Shell process making outbound connection)
                if conn["state"] == "ESTABLISHED" and conn["process"] in ["bash", "sh", "dash", "zsh"]:
                    await self.emit_event(
                        event_type="REVERSE_SHELL_NET",
                        details=f"Shell process established outbound connection to {conn['remote']}",
                        severity=Severity.CRITICAL,
                        pid=conn["pid"],
                        process=conn["process"]
                    )
                    self.alerted_connections.add(conn_id)

                # Rule 2: Suspicious Listening Port
                elif conn["state"] == "LISTEN" and conn["local_port"] in SUSPICIOUS_PORTS:
                    await self.emit_event(
                        event_type="SUSPICIOUS_LISTENER",
                        details=f"Process listening on known backdoor port {conn['local_port']}",
                        severity=Severity.HIGH,
                        pid=conn["pid"],
                        process=conn["process"]
                    )
                    self.alerted_connections.add(conn_id)
            
            # Clean up closed connections from cache
            self.alerted_connections.intersection_update(current_connection_ids)
            
            await asyncio.sleep(self.interval)

    async def start(self) -> None:
        """Starts the network monitoring loop."""
        self.is_running = True
        self._scan_task = asyncio.create_task(self._analyze_network())
        logger.info("Network Monitor started.")

    async def stop(self) -> None:
        """Stops the network monitoring loop cleanly."""
        self.is_running = False
        if self._scan_task:
            self._scan_task.cancel()
            try:
                await self._scan_task
            except asyncio.CancelledError:
                pass
        logger.info("Network Monitor stopped.")