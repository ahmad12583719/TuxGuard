"""
Base Monitor interface for the Ubuntu HIDS.
All specific monitors (Log, Process, FIM, etc.) must inherit from this class.
"""

from abc import ABC, abstractmethod
import logging
from typing import Any

from ids.engine.dispatcher import EventDispatcher
from ids.models.events import Event, Severity

logger = logging.getLogger(__name__)


class BaseMonitor(ABC):
    """
    Abstract base class for all IDS monitors.
    Enforces a standard lifecycle and provides event publishing capabilities.
    """

    def __init__(self, dispatcher: EventDispatcher, config: dict[str, Any] | None = None) -> None:
        """
        Initialize the monitor.
        
        Args:
            dispatcher: The core EventDispatcher for publishing events.
            config: A dictionary of configuration parameters specific to this monitor.
        """
        self.dispatcher = dispatcher
        self.config = config or {}
        self.is_running = False
        self.name = self.__class__.__name__

    @abstractmethod
    async def start(self) -> None:
        """
        Start the monitoring process. Must be implemented by subclasses.
        Should set self.is_running = True.
        """
        pass

    @abstractmethod
    async def stop(self) -> None:
        """
        Stop the monitoring process cleanly. Must be implemented by subclasses.
        Should set self.is_running = False.
        """
        pass

    async def emit_event(self, event_type: str, details: str, severity: Severity = Severity.INFO, **kwargs: Any) -> None:
        """
        Helper method to quickly publish an event to the dispatcher.
        """
        event = Event(
            module=self.name,
            event_type=event_type,
            details=details,
            severity=severity,
            **kwargs
        )
        await self.dispatcher.publish(event)