"""
Centralized Logging configuration for the Ubuntu HIDS.
Manages log rotation and distinct log files for system, events, and alerts.
"""

import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Optional

def setup_logging(base_dir: Optional[Path] = None) -> None:
    """
    Configures the logging system with rotating file handlers.
    
    Args:
        base_dir: The base directory for log files. Defaults to ./logs
    """
    if base_dir is None:
        base_dir = Path("logs")
        
    # Ensure log directory exists
    base_dir.mkdir(parents=True, exist_ok=True)
    
    # Standard format for all logs
    log_format = logging.Formatter(
        "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
    )
    
    # Helper to create handlers
    def create_rotating_handler(filename: str, level: int) -> RotatingFileHandler:
        filepath = base_dir / filename
        # 10 MB per file, keep 5 old copies
        handler = RotatingFileHandler(
            filepath, maxBytes=10*1024*1024, backupCount=5
        )
        handler.setLevel(level)
        handler.setFormatter(log_format)
        return handler

    # 1. System/Error Logger (Root Logger)
    root_logger = logging.getLogger()
    root_logger.setLevel(logging.INFO)
    
    # Clear existing handlers to prevent duplicates during testing
    if root_logger.hasHandlers():
        root_logger.handlers.clear()
        
    system_handler = create_rotating_handler("system.log", logging.INFO)
    error_handler = create_rotating_handler("error.log", logging.ERROR)
    
    root_logger.addHandler(system_handler)
    root_logger.addHandler(error_handler)

    # 2. Dedicated Security Events Logger
    events_logger = logging.getLogger("ids.events")
    events_logger.setLevel(logging.INFO)
    events_logger.propagate = False # Prevent double-logging to system.log
    events_logger.addHandler(create_rotating_handler("events.log", logging.INFO))

    # 3. Dedicated Security Alerts Logger
    alerts_logger = logging.getLogger("ids.alerts")
    alerts_logger.setLevel(logging.WARNING)
    alerts_logger.propagate = False
    alerts_logger.addHandler(create_rotating_handler("alerts.log", logging.WARNING))