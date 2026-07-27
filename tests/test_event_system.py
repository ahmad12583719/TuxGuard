import asyncio
import pytest
from ids.models.events import Event, Severity, Alert
from ids.engine.dispatcher import EventDispatcher

def test_event_creation():
    """Test standard event initialization and immutability."""
    evt = Event(
        module="SyslogMonitor",
        event_type="AUTH_FAILED",
        details="Failed SSH login for root",
        severity=Severity.HIGH,
        user="root",
        hostname="ubuntu-prod-1"
    )
    
    assert evt.module == "SyslogMonitor"
    assert evt.severity == Severity.HIGH
    assert evt.timestamp is not None
    
    # Test immutability
    with pytest.raises(Exception):
        evt.module = "NewModule"

@pytest.mark.asyncio
async def test_dispatcher_pub_sub():
    """Test that the dispatcher successfully routes events to subscribers."""
    dispatcher = EventDispatcher()
    received_events = []

    async def mock_subscriber(event: Event):
        received_events.append(event)

    dispatcher.subscribe(mock_subscriber)
    await dispatcher.start()

    test_event = Event(
        module="TestMonitor",
        event_type="TEST",
        details="Testing pub/sub",
        severity=Severity.INFO
    )

    await dispatcher.publish(test_event)
    
    # Allow a brief moment for the queue to process
    await asyncio.sleep(0.1) 
    await dispatcher.stop()

    assert len(received_events) == 1
    assert received_events[0].module == "TestMonitor"