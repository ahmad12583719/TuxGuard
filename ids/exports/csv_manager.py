"""
CSV Export Manager for the Ubuntu HIDS.
Handles daily log rotation and safe appending of events to CSV files.
"""

import csv
import logging
import asyncio
from pathlib import Path
from datetime import datetime, timedelta

from ids.models.events import Event
from ids.engine.dispatcher import EventDispatcher

logger = logging.getLogger(__name__)

class CSVManager:
    """
    Subscribes to events and appends them to a daily rotating CSV file.
    """
    
    def __init__(self, dispatcher: EventDispatcher, export_dir: str | Path = "exports"):
        self.export_dir = Path(export_dir)
        self.export_dir.mkdir(parents=True, exist_ok=True)
        self.dispatcher = dispatcher
        
        self.headers = [
            "Timestamp", "Module", "Severity", "Event", "User", 
            "PID", "Process", "Details", "Recommendation"
        ]
        
        self.dispatcher.subscribe(self._process_event)
        logger.info(f"CSVManager initialized at {self.export_dir}")

    def _get_current_file(self) -> Path:
        """Determine the file path for today's logs."""
        date_str = datetime.now().strftime("%Y-%m-%d")
        return self.export_dir / f"events_{date_str}.csv"

    def _append_sync(self, event: Event) -> None:
        """Synchronous file write operation."""
        file_path = self._get_current_file()
        file_exists = file_path.exists()
        
        try:
            with open(file_path, mode='a', newline='', encoding='utf-8') as f:
                writer = csv.writer(f)
                if not file_exists:
                    # Write headers if this is a new file
                    writer.writerow(self.headers)
                    
                writer.writerow([
                    event.timestamp,
                    event.module,
                    event.severity.name,
                    event.event_type,
                    event.user or "",
                    event.pid or "",
                    event.process or "",
                    event.details,
                    event.recommendation or ""
                ])
        except IOError as e:
            logger.error(f"Failed to write to CSV {file_path}: {e}")

    async def _process_event(self, event: Event) -> None:
        """Async callback triggered by the dispatcher."""
        await asyncio.to_thread(self._append_sync, event)

    def cleanup_old_exports(self, days_to_keep: int = 30) -> int:
        """
        Deletes CSV log files older than the specified retention period.
        
        Returns:
            int: The number of files deleted.
        """
        cutoff_date = datetime.now() - timedelta(days=days_to_keep)
        deleted_count = 0
        
        for csv_file in self.export_dir.glob("events_*.csv"):
            try:
                # Filename format: events_YYYY-MM-DD.csv
                date_str = csv_file.stem.split('_')[1]
                file_date = datetime.strptime(date_str, "%Y-%m-%d")
                
                if file_date < cutoff_date:
                    csv_file.unlink()
                    logger.info(f"Deleted old export file: {csv_file}")
                    deleted_count += 1
            except (IndexError, ValueError):
                logger.warning(f"Unrecognized file format in exports directory: {csv_file}")
                
        return deleted_count