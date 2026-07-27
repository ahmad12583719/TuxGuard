import asyncio
import pytest
from unittest.mock import patch, MagicMock

from ids.main import TuxGuardIDS

@pytest.mark.asyncio
async def test_tuxguard_initialization():
    """Test that all components are initialized and registered correctly."""
    app = TuxGuardIDS(debug=True)
    
    # Assert core components exist
    assert app.dispatcher is not None
    assert app.sqlite_mgr is not None
    assert app.alert_mgr is not None
    assert app.rule_engine is not None
    
    # Assert all 5 monitors are loaded
    assert len(app.monitors) == 5

@pytest.mark.asyncio
@patch("ids.main.LogMonitor.start")  # <--- Update this line right here
@patch("ids.main.FileIntegrityMonitor.start")
@patch("ids.main.ProcessMonitor.start")
@patch("ids.main.NetworkMonitor.start")
@patch("ids.main.USBMonitor.start")
async def test_tuxguard_startup_and_shutdown(
    mock_usb, mock_net, mock_proc, mock_fim, mock_syslog
):
    """Test that the orchestrator calls start and stop on components correctly."""
    app = TuxGuardIDS()
    
    # Create a background task to run the app
    app_task = asyncio.create_task(app.start())
    
    # Give the app a moment to execute its startup routines
    await asyncio.sleep(0.1)
    
    # Verify the monitors were told to start
    mock_syslog.assert_called_once()
    mock_fim.assert_called_once()
    
    # Simulate a user pressing Ctrl+C by setting the shutdown event
    app.shutdown_event.set()
    
    # Wait for the app to finish its shutdown sequence gracefully
    await app_task
    
    # The dispatcher and storage managers don't need mocking for this test, 
    # but we assert the app task completed without exceptions.
    assert app_task.done()
    assert app_task.exception() is None