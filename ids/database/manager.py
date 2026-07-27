"""
SQLite Database Manager for the Ubuntu HIDS.
Provides non-blocking relational storage for events and alerts.
"""

import sqlite3
import logging
import asyncio
from pathlib import Path

from ids.models.events import Event
from ids.engine.dispatcher import EventDispatcher

logger = logging.getLogger(__name__)

class DatabaseManager:
    """
    Subscribes to events and stores them in a local SQLite database.
    Offloads synchronous DB writes to a background thread to prevent blocking.
    """
    
    def __init__(self, dispatcher: EventDispatcher, db_path: str | Path = "data/ids.db"):
        self.db_path = Path(db_path)
        # Ensure the data directory exists
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        
        self.dispatcher = dispatcher
        self._init_db()
        
        # Subscribe to all events
        self.dispatcher.subscribe(self._process_event)
        logger.info(f"DatabaseManager initialized at {self.db_path}")

    def _init_db(self) -> None:
        """Create the database schema and indexes if they do not exist."""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    module TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    details TEXT,
                    severity TEXT NOT NULL,
                    user TEXT,
                    hostname TEXT,
                    pid INTEGER,
                    process TEXT,
                    recommendation TEXT
                )
            ''')
            # Create indexes for fast querying and sorting
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_timestamp ON events(timestamp)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_severity ON events(severity)')
            cursor.execute('CREATE INDEX IF NOT EXISTS idx_module ON events(module)')
            conn.commit()

    def _insert_event_sync(self, event: Event) -> None:
        """Synchronous insert operation (intended to be run in a thread)."""
        try:
            with sqlite3.connect(self.db_path, timeout=5.0) as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    INSERT INTO events (
                        timestamp, module, event_type, details, severity, 
                        user, hostname, pid, process, recommendation
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ''', (
                    event.timestamp, event.module, event.event_type, event.details,
                    event.severity.name, event.user, event.hostname, event.pid,
                    event.process, event.recommendation
                ))
                conn.commit()
        except sqlite3.Error as e:
            logger.error(f"Database insertion failed: {e}")

    async def _process_event(self, event: Event) -> None:
        """Async callback triggered by the dispatcher."""
        # Execute the blocking database write in a separate thread
        await asyncio.to_thread(self._insert_event_sync, event)