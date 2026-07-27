import asyncio
import pytest
from pathlib import Path

from ids.engine.dispatcher import EventDispatcher
from ids.monitors.fim import FileIntegrityMonitor
from ids.models.events import Severity

@pytest.mark.asyncio
async def test_file_integrity_monitor(tmp_path: Path):
    """
    Test FIM's ability to detect file creation, modification, and deletion.
    """
    # 1. Setup isolated test directory
    test_dir = tmp_path / "etc_mock"
    test_dir.mkdir()
    
    passwd_mock = test_dir / "passwd"
    passwd_mock.write_text("root:x:0:0:root:/root:/bin/bash\n")
    
    dispatcher = EventDispatcher()
    
    # 2. Track emitted events
    emitted_events = []
    async def event_catcher(event):
        emitted_events.append(event)
        
    dispatcher.subscribe(event_catcher)
    await dispatcher.start()
    
    # 3. Start FIM with an aggressive interval (0.1 seconds) for testing
    monitor = FileIntegrityMonitor(
        dispatcher, 
        config={
            "paths": [str(test_dir)],
            "interval": 0.1
        }
    )
    await monitor.start()
    
    # Wait for initial baseline to build
    await asyncio.sleep(0.05) 
    
    # --- TEST 1: Modification ---
    passwd_mock.write_text("root:x:0:0:root:/root:/bin/bash\nhacker:x:1000:1000::/home/hacker:/bin/bash\n")
    await asyncio.sleep(0.15) # Wait for next scan cycle
    
    # --- TEST 2: Creation ---
    shadow_mock = test_dir / "shadow"
    shadow_mock.write_text("root:$6$xyz...:18000:0:99999:7:::\n")
    await asyncio.sleep(0.15)
    
    # --- TEST 3: Deletion ---
    passwd_mock.unlink()
    await asyncio.sleep(0.15)
    
    # 4. Teardown
    await monitor.stop()
    await dispatcher.stop()
    
    # 5. Assertions
    assert len(emitted_events) == 3
    
    # Ensure all event types fired correctly
    event_types = [e.event_type for e in emitted_events]
    assert "FIM_MODIFIED" in event_types
    assert "FIM_CREATED" in event_types
    assert "FIM_DELETED" in event_types
    
    # Verify severity scaling
    mod_event = next(e for e in emitted_events if e.event_type == "FIM_MODIFIED")
    assert mod_event.severity == Severity.CRITICAL