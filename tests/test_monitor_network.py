import asyncio
import pytest
from unittest.mock import patch

from ids.engine.dispatcher import EventDispatcher
from ids.monitors.network import NetworkMonitor
from ids.models.events import Severity

@pytest.mark.asyncio
async def test_network_monitor_detections():
    """
    Test that the NetworkMonitor decodes hex IPs correctly and triggers
    alerts for reverse shells and suspicious listeners.
    """
    dispatcher = EventDispatcher()
    
    emitted_events = []
    async def event_catcher(event):
        emitted_events.append(event)
        
    dispatcher.subscribe(event_catcher)
    await dispatcher.start()
    
    monitor = NetworkMonitor(dispatcher, config={"interval": 0.1})
    
    # Fake parsed connections that would normally come from /proc/net/tcp
    mock_connections = [
        # Normal web server listening
        {"state": "LISTEN", "local": "0.0.0.0:80", "remote": "0.0.0.0:0", 
         "local_port": 80, "remote_port": 0, "pid": 111, "process": "nginx"},
         
        # Malware listening on port 4444
        {"state": "LISTEN", "local": "0.0.0.0:4444", "remote": "0.0.0.0:0", 
         "local_port": 4444, "remote_port": 0, "pid": 222, "process": "python3"},
         
        # Bash establishing an outbound connection (Reverse Shell)
        {"state": "ESTABLISHED", "local": "192.168.1.10:54321", "remote": "10.0.0.5:1337", 
         "local_port": 54321, "remote_port": 1337, "pid": 333, "process": "bash"}
    ]
    
    with patch.object(monitor, '_scan_tcp_sync', return_value=mock_connections):
        await monitor.start()
        await asyncio.sleep(0.2)
        await monitor.stop()
        
    await dispatcher.stop()
    
    assert len(emitted_events) == 2
    
    event_types = {e.event_type: e for e in emitted_events}
    
    assert "SUSPICIOUS_LISTENER" in event_types
    assert event_types["SUSPICIOUS_LISTENER"].pid == 222
    assert event_types["SUSPICIOUS_LISTENER"].severity == Severity.HIGH
    
    assert "REVERSE_SHELL_NET" in event_types
    assert event_types["REVERSE_SHELL_NET"].pid == 333
    assert event_types["REVERSE_SHELL_NET"].severity == Severity.CRITICAL

def test_hex_conversion():
    """Test the kernel memory hex decoders."""
    dispatcher = EventDispatcher()
    monitor = NetworkMonitor(dispatcher)
    
    # 0100007F in little endian hex is 127.0.0.1
    assert monitor._hex_to_ip("0100007F") == "127.0.0.1"
    
    # 115C in hex is 4444
    assert monitor._hex_to_port("115C") == 4444