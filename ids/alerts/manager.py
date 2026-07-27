"""
Alert Manager for the Ubuntu HIDS.
Evaluates incoming events, escalates severe ones to Alerts, and maintains state for the TUI.
"""

import logging
from collections import deque
from typing import List

from ids.engine.dispatcher import EventDispatcher
from ids.models.events import Event, Alert, Severity

logger = logging.getLogger(__name__)
alerts_logger = logging.getLogger("ids.alerts")

class AlertManager:
    """
    Subscribes to the EventDispatcher, escalates high severity events to Alerts,
    and maintains an in-memory cache of recent alerts.
    """
    
    def __init__(self, dispatcher: EventDispatcher, max_cache_size: int = 100):
        """
        Initialize the AlertManager.
        
        Args:
            dispatcher: The event dispatcher to subscribe to.
            max_cache_size: Maximum number of alerts to hold in memory.
        """
        self.dispatcher = dispatcher
        self._alert_cache: deque[Alert] = deque(maxlen=max_cache_size)
        
        # Subscribe to the event stream
        self.dispatcher.subscribe(self._process_event)
        logger.info("AlertManager initialized and subscribed to EventDispatcher.")

    async def _process_event(self, event: Event) -> None:
        """
        Callback to process incoming events.
        Escalates to an Alert if severity is HIGH or CRITICAL.
        
        Args:
            event: The incoming Event object.
        """
        if event.severity in [Severity.HIGH, Severity.CRITICAL]:
            alert = Alert(
                module=event.module,
                description=f"Escalated from Event: {event.details}",
                source=event.event_type,
                severity=event.severity,
                timestamp=event.timestamp,
                user=event.user,
                pid=event.pid,
                process=event.process,
                recommendation=event.recommendation or "Investigate immediately."
            )
            self._register_alert(alert)

    def _register_alert(self, alert: Alert) -> None:
        """
        Stores the alert in the cache and writes it to the dedicated alert log.
        
        Args:
            alert: The Alert object to register.
        """
        self._alert_cache.append(alert)
        alerts_logger.warning(
            f"ALERT [{alert.severity.name}] from {alert.module}: {alert.description}"
        )

    def get_recent_alerts(self) -> List[Alert]:
        """
        Retrieve a list of the most recent alerts (used by CLI/TUI).
        
        Returns:
            List[Alert]: The currently cached alerts.
        """
        return list(self._alert_cache)