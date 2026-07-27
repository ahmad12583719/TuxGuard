import asyncio
import pytest
from pathlib import Path
import sqlite3
import csv

from ids.engine.dispatcher import EventDispatcher
from ids.models.events import Event, Severity
from ids.database.manager import DatabaseManager
from ids.exports.csv_manager import CSVManager

@pytest.mark.asyncio
async def test_database_and_csv_storage(tmp_path: Path):
    """Test that events are properly intercepted and written to SQLite and CSV."""
    dispatcher = EventDispatcher()
    
    # Use pytest's tmp_path fixture for isolated test environments
    db_path = tmp_path / "data" / "ids_test.db"
    csv_dir = tmp_path / "exports"
    
    db_manager = DatabaseManager(dispatcher, db_path=db_path)
    csv_manager = CSVManager(dispatcher, export_dir=csv_dir)
    
    await dispatcher.start()
    
    test_event = Event(
        module="TestMonitor",
        event_type="DB_TEST",
        details="Testing concurrent DB and CSV insertion",
        severity=Severity.HIGH,
        user="ubuntu",
        pid=9999
    )
    
    # Fire the event
    await dispatcher.publish(test_event)
    
    # Yield control to allow background threads to complete disk I/O
    await asyncio.sleep(0.2)
    await dispatcher.stop()
    
    # 1. Verify SQLite Database Write
    assert db_path.exists()
    with sqlite3.connect(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT module, event_type, severity, pid FROM events")
        rows = cursor.fetchall()
        assert len(rows) == 1
        assert rows[0] == ("TestMonitor", "DB_TEST", "HIGH", 9999)
        
    # 2. Verify CSV Export Write
    csv_files = list(csv_dir.glob("events_*.csv"))
    assert len(csv_files) == 1
    
    with open(csv_files[0], 'r', encoding='utf-8') as f:
        reader = csv.reader(f)
        lines = list(reader)
        assert len(lines) == 2  # Header Row + 1 Data Row
        assert lines[0][0] == "Timestamp"          # Check Header
        assert lines[1][1] == "TestMonitor"        # Check Module
        assert lines[1][2] == "HIGH"               # Check Severity
        assert lines[1][5] == "9999"               # Check PID