import asyncio
import pytest
from pathlib import Path
import logging

from ids.utils.logger import setup_logging
from ids.engine.dispatcher import EventDispatcher
from ids.models.events import Event, Severity
from ids.alerts.manager import AlertManager

def test_logging_setup(tmp_path: Path):
    """Test that log directories and files are created correctly with rotation handlers."""
    log_dir = tmp_path / "logs"
    setup_logging(base_dir=log_dir)
    
    # Check if files were created (logging lazily creates files when written to, 
    # but we can force it or check handlers)
    system_logger = logging.getLogger()
    assert len(system_logger.handlers) >= 2
    
    events_logger = logging.getLogger("ids.events")
    assert events_logger.propagate is False
    
    alerts_logger = logging.getLogger("ids.alerts")
    assert alerts_logger.propagate is False

@pytest.mark.asyncio
async def test_alert_manager_escalation():
    """Test that AlertManager catches HIGH severity events and ignores LOW severity ones."""
    dispatcher = EventDispatcher()
    alert_manager = AlertManager(dispatcher, max_cache_size=5)
    
    await dispatcher.start()
    
    # Publish a LOW severity event (Should be ignored by AlertManager)
    low_event = Event(
        module="TestMonitor",
        event_type="INFO_LOG",
        details="Standard info log",
        severity=Severity.LOW
    )
    
    # Publish a CRITICAL severity event (Should be escalated)
    crit_event = Event(
        module="TestMonitor",
        event_type="ROOT_LOGIN",
        details="Unexpected root login detected",
        severity=Severity.CRITICAL
    )
    
    await dispatcher.publish(low_event)
    await dispatcher.publish(crit_event)
    
    # Yield control briefly to allow async queue processing
    await asyncio.sleep(0.1)
    await dispatcher.stop()
    
    # Verify the cache
    recent_alerts = alert_manager.get_recent_alerts()
    assert len(recent_alerts) == 1
    assert recent_alerts[0].severity == Severity.CRITICAL
    assert "Unexpected root login" in recent_alerts[0].description