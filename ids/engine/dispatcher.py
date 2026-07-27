"""
Asynchronous Event Dispatcher for the Ubuntu HIDS.
Handles routing events from Monitors to the Rule Engine and Storage modules.
"""

import asyncio
import logging
from typing import Callable, Awaitable

from ids.models.events import Event

logger = logging.getLogger(__name__)

# Type alias for subscriber callbacks
SubscriberCallback = Callable[[Event], Awaitable[None]]

class EventDispatcher:
    """
    Pub/Sub event broker.
    Manages an async queue to decouple event generation from event processing.
    """
    def __init__(self) -> None:
        self._queue: asyncio.Queue[Event] = asyncio.Queue()
        self._subscribers: list[SubscriberCallback] = []
        self._running: bool = False
        self._worker_task: asyncio.Task | None = None

    def subscribe(self, callback: SubscriberCallback) -> None:
        """
        Register an asynchronous callback to receive events.
        
        Args:
            callback: An async function that takes an Event as its only argument.
        """
        if callback not in self._subscribers:
            self._subscribers.append(callback)
            logger.debug(f"Subscriber added: {callback.__name__}")

    async def publish(self, event: Event) -> None:
        """
        Push a new event into the dispatch queue.
        
        Args:
            event: The Event object to dispatch.
        """
        await self._queue.put(event)

    async def _worker(self) -> None:
        """Background task that processes the queue and triggers callbacks."""
        while self._running:
            try:
                event = await self._queue.get()
                
                # Broadcast event to all subscribers concurrently
                tasks = [
                    asyncio.create_task(sub(event)) 
                    for sub in self._subscribers
                ]
                if tasks:
                    await asyncio.gather(*tasks, return_exceptions=True)
                    
                self._queue.task_done()
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error(f"Error in EventDispatcher worker: {e}")

    async def start(self) -> None:
        """Start the background dispatcher worker."""
        if not self._running:
            self._running = True
            self._worker_task = asyncio.create_task(self._worker())
            logger.info("Event Dispatcher started.")

    async def stop(self) -> None:
        """Stop the dispatcher and wait for pending events to process."""
        self._running = False
        if self._worker_task:
            self._worker_task.cancel()
            try:
                await self._worker_task
            except asyncio.CancelledError:
                pass
        logger.info("Event Dispatcher stopped.")