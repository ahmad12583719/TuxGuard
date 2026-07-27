import asyncio
import pytest

from ids.engine.dispatcher import EventDispatcher
from ids.monitors.usb import USBMonitor
from ids.models.events import Severity

@pytest.mark.asyncio
async def test_usb_monitor_detections():
    """
    Test that the USBMonitor correctly identifies storage devices and rogue keyboards.
    """
    dispatcher = EventDispatcher()
    
    emitted_events = []
    async def event_catcher(event):
        emitted_events.append(event)
        
    dispatcher.subscribe(event_catcher)
    await dispatcher.start()
    
    monitor = USBMonitor(dispatcher)
    
    # Simulate dmesg output for a Rubber Ducky (Keyboard) insertion
    dmesg_lines = [
        "[ 1234.567890] usb 1-1: new high-speed USB device number 4 using xhci_hcd",
        "[ 1234.567890] usb 1-1: New USB device found, idVendor=0781, idProduct=5581",
        "[ 1234.567890] input: Logitech USB Keyboard as /devices/pci0000:00/0000:00:14.0/usb1/1-1/input0",
        "[ 1235.123456] usb-storage 1-2:1.0: USB Mass Storage device detected",
        "[ 1236.000000] usb 1-1: USB disconnect, device number 4"
    ]
    
    # Feed the mocked lines directly to the analyzer
    for line in dmesg_lines:
        await monitor._analyze_line(line)
        
    # FIX: Give the async dispatcher queue 100ms to process the emitted events
    await asyncio.sleep(0.1) 
        
    await dispatcher.stop()
    
    # Assertions
    assert len(emitted_events) == 4
    
    event_types = {e.event_type: e for e in emitted_events}
    
    assert "USB_INSERTED" in event_types
    assert "0781" in event_types["USB_INSERTED"].details
    
    assert "USB_KEYBOARD_DETECTED" in event_types
    assert event_types["USB_KEYBOARD_DETECTED"].severity == Severity.HIGH
    assert "Logitech USB Keyboard" in event_types["USB_KEYBOARD_DETECTED"].details
    
    assert "USB_STORAGE_DETECTED" in event_types
    assert event_types["USB_STORAGE_DETECTED"].severity == Severity.MEDIUM
    
    assert "USB_REMOVED" in event_types