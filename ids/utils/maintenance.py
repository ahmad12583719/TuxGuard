import logging
from pathlib import Path
import sqlite3

logger = logging.getLogger(__name__)

class StorageManager:
    """Manages database retention policies and CSV archive cleanups."""

    def __init__(self, db_path: str | Path = "data/ids.db", max_age_days: int = 30):
        self.db_path = Path(db_path)
        self.max_age_days = max_age_days

    def purge_old_events(self) -> None:
        """Deletes events older than the specified retention window from SQLite."""
        if not self.db_path.exists():
            return

        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()

            cursor.execute(
                "DELETE FROM events WHERE timestamp < datetime('now', ?)",
                (f"-{self.max_age_days} days",)
            )
            deleted_count = cursor.rowcount
            conn.commit()
            conn.close()

            if deleted_count > 0:
                logger.info(f"StorageManager purged {deleted_count} stale events older than {self.max_age_days} days.")

        except Exception as e:
            logger.error(f"StorageManager failed to prune database: {e}")
