import asyncio
import pytest
from pathlib import Path

from ids.engine.dispatcher import EventDispatcher
from ids.monitors.logs import LogMonitor
from ids.models.events import Severity

@pytest.mark.asyncio
async def test_log_monitor_detection(tmp_path: Path):
    """
    Test that the LogMonitor can read a file, match regex signatures, 
    and emit the correct events.
    """
    # Create a mock auth.log file
    mock_log = tmp_path / "mock_auth.log"
    mock_log.write_text("Jul 28 10:00:00 server sshd[123]: Initializing...\n")
    
    dispatcher = EventDispatcher()
    
    # Track emitted events
    emitted_events = []
    async def event_catcher(event):
        emitted_events.append(event)
    
    dispatcher.subscribe(event_catcher)
    await dispatcher.start()
    
    # Initialize monitor pointing to our mock file
    monitor = LogMonitor(dispatcher, config={"log_files": [str(mock_log)]})
    await monitor.start()
    
    # Give the tail process a moment to spin up
    await asyncio.sleep(0.2)
    
    # Simulate an attacker trying to login and failing
    with open(mock_log, "a") as f:
        f.write("Jul 28 10:05:00 server sshd[123]: Failed password for invalid user admin from 192.168.1.50 port 22 ssh2\n")
        f.write("Jul 28 10:06:00 server sudo:  hacker : user NOT in sudoers\n")
        
    # Give the monitor time to process the new lines
    await asyncio.sleep(0.3)
    
    await monitor.stop()
    await dispatcher.stop()
    
    # Assertions
    assert len(emitted_events) == 2
    
    # Check SSH Event
    ssh_event = emitted_events[0]
    assert ssh_event.event_type == "SSH_AUTH_FAIL"
    assert ssh_event.severity == Severity.HIGH
    assert ssh_event.user == "admin"
    assert "192.168.1.50" in ssh_event.details
    
    # Check Sudo Event
    sudo_event = emitted_events[1]
    assert sudo_event.event_type == "SUDO_ABUSE"
    assert sudo_event.severity == Severity.HIGH
    assert sudo_event.user == "hacker"