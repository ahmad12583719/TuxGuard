"""
Core Engine for the Ubuntu HIDS.
Responsible for orchestrating the EventDispatcher and all Monitor plugins.
"""

import asyncio
import logging
from typing import Type

from ids.engine.dispatcher import EventDispatcher
from ids.plugins.base import BaseMonitor

logger = logging.getLogger(__name__)


class IDSEngine:
    """
    Main engine orchestrating the IDS lifecycle.
    Manages the initialization, execution, and teardown of all components.
    """

    def __init__(self) -> None:
        self.dispatcher = EventDispatcher()
        self.monitors: list[BaseMonitor] = []
        self._running: bool = False

    def register_monitor(self, monitor_class: Type[BaseMonitor], config: dict | None = None) -> None:
        """
        Instantiate and register a monitor class with the engine.
        
        Args:
            monitor_class: A class inheriting from BaseMonitor.
            config: Configuration dictionary for the monitor.
        """
        if not issubclass(monitor_class, BaseMonitor):
            raise TypeError(f"{monitor_class.__name__} must inherit from BaseMonitor")
            
        monitor_instance = monitor_class(dispatcher=self.dispatcher, config=config)
        self.monitors.append(monitor_instance)
        logger.info(f"Registered monitor: {monitor_instance.name}")

    async def start(self) -> None:
        """Start the dispatcher and all registered monitors concurrently."""
        if self._running:
            return

        self._running = True
        logger.info("Starting IDS Engine...")

        # 1. Start the event dispatcher
        await self.dispatcher.start()

        # 2. Start all monitors concurrently
        if self.monitors:
            start_tasks = [monitor.start() for monitor in self.monitors]
            results = await asyncio.gather(*start_tasks, return_exceptions=True)
            
            for monitor, result in zip(self.monitors, results):
                if isinstance(result, Exception):
                    logger.error(f"Failed to start {monitor.name}: {result}")
                else:
                    logger.info(f"{monitor.name} started successfully.")
        else:
            logger.warning("No monitors registered. Engine is running idle.")

    async def stop(self) -> None:
        """Stop all monitors concurrently, then stop the dispatcher."""
        if not self._running:
            return

        logger.info("Stopping IDS Engine...")
        self._running = False

        # 1. Stop all monitors concurrently
        if self.monitors:
            stop_tasks = [monitor.stop() for monitor in self.monitors]
            results = await asyncio.gather(*stop_tasks, return_exceptions=True)
            
            for monitor, result in zip(self.monitors, results):
                if isinstance(result, Exception):
                    logger.error(f"Error stopping {monitor.name}: {result}")
                else:
                    logger.info(f"{monitor.name} stopped successfully.")

        # 2. Stop the event dispatcher
        await self.dispatcher.stop()
        logger.info("IDS Engine stopped.")