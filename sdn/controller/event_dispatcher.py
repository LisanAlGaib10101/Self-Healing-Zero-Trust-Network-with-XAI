import logging
import json
import requests
from os_ken.lib import hub

logger = logging.getLogger(__name__)

class EventDispatcher:
    """
    Asynchronously dispatches security events and flows to the Dashboard Backend API.
    Uses os-ken's hub (eventlet) for non-blocking execution.
    """
    def __init__(self, backend_url="http://127.0.0.1:8000/api/internal/ingest"):
        self.backend_url = backend_url
        self.queue = hub.Queue()
        self.running = True
        self.thread = hub.spawn(self._worker)
        logger.info(f"EventDispatcher initialized. Target: {self.backend_url}")

    def dispatch(self, event_type: str, data: dict):
        """
        Best-effort, non-blocking dispatch.
        Drops event if queue is full to protect controller memory.
        """
        try:
            if self.queue.qsize() < 1000:
                self.queue.put_nowait({
                    "type": event_type,
                    "data": data
                })
            else:
                logger.debug(f"EventDispatcher queue full, dropping {event_type}")
        except Exception as e:
            logger.debug(f"EventDispatcher enqueue failed: {e}")

    def _worker(self):
        while self.running:
            try:
                event = self.queue.get()
                self._post_event(event)
                hub.sleep(0.001)  # yield
            except Exception as e:
                logger.debug(f"EventDispatcher worker error: {e}")
                hub.sleep(1)

    def _post_event(self, event):
        try:
            # Short timeout to ensure we don't stall even if monkey-patched
            requests.post(
                self.backend_url,
                json=event,
                timeout=2.0
            )
        except requests.exceptions.RequestException:
            # Backend might be down, ignore silently to prevent log spam
            pass
        except Exception as e:
            logger.debug(f"EventDispatcher POST failed: {e}")

    def stop(self):
        self.running = False
        if self.thread:
            hub.kill(self.thread)
