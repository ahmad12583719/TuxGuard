import asyncio
import pytest
from ids.plugins.base import BaseMonitor
from ids.engine.core import IDSEngine
from ids.models.events import Event

# Create a Dummy Monitor for testing the Engine
class DummyMonitor(BaseMonitor):
    async def start(self) -> None:
        self.is_running = True
        await self.emit_event(event_type="TEST_START", details="Dummy monitor started")
        
    async def stop(self) -> None:
        self.is_running = False

@pytest.mark.asyncio
async def test_engine_registration_and_lifecycle():
    """Test that the engine registers, starts, and stops monitors correctly."""
    engine = IDSEngine()
    
    # Track received events
    received_events = []
    async def mock_subscriber(event: Event):
        received_events.append(event)
        
    engine.dispatcher.subscribe(mock_subscriber)
    
    # Register Dummy Monitor
    engine.register_monitor(DummyMonitor, config={"test": True})
    assert len(engine.monitors) == 1
    assert isinstance(engine.monitors[0], DummyMonitor)
    
    # Start Engine
    await engine.start()
    
    # Assert Monitor is running
    assert engine.monitors[0].is_running is True
    
    # Yield control briefly to let dispatcher process the queue
    await asyncio.sleep(0.1)
    
    # Assert Event was emitted and routed
    assert len(received_events) == 1
    assert received_events[0].module == "DummyMonitor"
    assert received_events[0].event_type == "TEST_START"
    
    # Stop Engine
    await engine.stop()
    assert engine.monitors[0].is_running is False
    assert engine._running is False

def test_invalid_monitor_registration():
    """Test that the engine rejects invalid monitors."""
    engine = IDSEngine()
    
    class NotAMonitor:
        pass
        
    with pytest.raises(TypeError):
        engine.register_monitor(NotAMonitor)