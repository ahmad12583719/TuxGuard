import asyncio
import logging
import signal
from typing import List, Any

# Core Engine
from ids.engine.dispatcher import EventDispatcher
from ids.engine.rules import RuleEngine

# Storage & Alerts
from ids.database.manager import DatabaseManager
from ids.exports.csv_manager import CSVManager
from ids.alerts.manager import AlertManager
from ids.utils.maintenance import StorageManager

# Monitors
from ids.monitors.logs import LogMonitor
from ids.monitors.fim import FileIntegrityMonitor
from ids.monitors.process import ProcessMonitor
from ids.monitors.network import NetworkMonitor
from ids.monitors.usb import USBMonitor

storage_manager = StorageManager(db_path="data/ids.db", max_age_days=30)
storage_manager.purge_old_events()

logger = logging.getLogger("TuxGuard")

class TuxGuardIDS:
    def __init__(self, debug: bool = False):
        self.debug = debug
        
        # 1. Initialize Core Dispatcher
        self.dispatcher = EventDispatcher()
        
        # 2. Initialize Storage and Alert Handlers
        self.sqlite_mgr = DatabaseManager(self.dispatcher)
        self.csv_mgr = CSVManager(self.dispatcher)
        self.alert_mgr = AlertManager(self.dispatcher)
        self.rule_engine = RuleEngine(self.dispatcher)
        
        # 3. Initialize Monitors
        self.monitors: List[Any] = [
            LogMonitor(self.dispatcher),
            FileIntegrityMonitor(self.dispatcher),
            ProcessMonitor(self.dispatcher),
            NetworkMonitor(self.dispatcher),
            USBMonitor(self.dispatcher)
        ]
        
        self.shutdown_event = asyncio.Event()

    async def start(self) -> None:
        """Starts all components of the IDS."""
        logger.info("Initializing TuxGuard HIDS...")
        
        # Start Engine 
        await self.dispatcher.start()
        
        # Start Monitors
        for monitor in self.monitors:
            await monitor.start()
            
        logger.info("TuxGuard HIDS is now active and monitoring the system.")
        
        # Keep the main coroutine alive until a shutdown signal is received
        await self.shutdown_event.wait()

    async def stop(self) -> None:
        """Stops all components gracefully."""
        logger.info("Initiating graceful shutdown...")
        
        # Stop Monitors first to halt incoming events
        for monitor in self.monitors:
            await monitor.stop()
            
        # Stop Dispatcher last to ensure queued events are processed
        await self.dispatcher.stop()
        
        logger.info("Shutdown complete. Goodbye.")

# The asynchronous orchestrator
async def async_main():
    app = TuxGuardIDS()
    
    # Handle graceful shutdown on Ctrl+C (SIGINT) or SIGTERM
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, app.shutdown_event.set)
        
    await app.start()
    await app.stop()

# The synchronous entry point for the CLI command
def main():
    logging.basicConfig(level=logging.DEBUG)
    try:
        asyncio.run(async_main())
    except KeyboardInterrupt:
        pass

if __name__ == "__main__":
    main()