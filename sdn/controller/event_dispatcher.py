import logging
import json
import queue
import requests
from os_ken.lib import hub

logger = logging.getLogger(__name__)

class EventDispatcher:
    """
    Asynchronously dispatches security events and flows to the Dashboard Backend API.
    Uses os-ken's hub (eventlet) for non-blocking execution.
    """
    def __init__(
        self,
        backend_url="http://127.0.0.1:8000/api/internal/ingest",
        max_queue_size: int = 1000,
        start_worker: bool = True
    ):
        self.backend_url = backend_url
        self.max_queue_size = max_queue_size
        self.queue = hub.Queue()
        self.dropped_flow_count = 0
        self.running = True
        self.thread = hub.spawn(self._worker) if start_worker else None
        logger.info(f"EventDispatcher initialized. Target: {self.backend_url} (max_queue_size={self.max_queue_size})")

    def get_dropped_count(self) -> int:
        """Returns the number of low-priority FLOW events dropped due to queue congestion."""
        return self.dropped_flow_count

    def dispatch(self, event_type: str, data: dict):
        """
        Best-effort, non-blocking dispatch.
        If queue is full, drops the oldest low-priority FLOW event to make room.
        Never drops DECISION or MITIGATION events. Preserves FIFO event order per flow_id.
        """
        event_item = {
            "type": event_type,
            "data": data
        }
        drop_occurred = False
        try:
            with self.queue.mutex:
                if len(self.queue.queue) >= self.max_queue_size:
                    flow_idx = None
                    for idx, item in enumerate(self.queue.queue):
                        if item.get("type") == "FLOW":
                            flow_idx = idx
                            break

                    if flow_idx is not None:
                        del self.queue.queue[flow_idx]
                        self.dropped_flow_count += 1
                        drop_occurred = True
                    elif event_type == "FLOW":
                        self.dropped_flow_count += 1
                        drop_occurred = True
                        return

            if drop_occurred:
                self._warn("queue-drop", f"[DISPATCHER] Dropped {self.dropped_flow_count} low-priority FLOW events (queue full at {self.max_queue_size})")

            self.queue.put_nowait(event_item)
        except Exception as e:
            logger.debug(f"EventDispatcher enqueue failed: {e}")

    def _worker(self):
        while self.running:
            try:
                # Use a timeout on queue.get so worker can periodically check self.running
                event = self.queue.get(timeout=0.2)
                if not self.running or event.get("type") == "STOP":
                    break
                self._post_event(event)
                hub.sleep(0.001)  # yield
            except (getattr(hub, 'QueueEmpty', queue.Empty), queue.Empty):
                continue
            except Exception as e:
                if not self.running:
                    break
                logger.debug(f"EventDispatcher worker error: {e}")
                hub.sleep(1)

    def _warn(self, key: str, msg: str):
        """Rate-limited warning (max once per 10s per key) to avoid log spam."""
        import time
        if not hasattr(self, '_last_warn'):
            self._last_warn = {}
        now = time.time()
        if now - self._last_warn.get(key, 0) >= 10:
            self._last_warn[key] = now
            logger.warning(msg)

    def _post_event(self, event):
        event_type = event.get("type", "?")
        try:
            # Short timeout to ensure we don't stall even if monkey-patched
            resp = requests.post(
                self.backend_url,
                json=event,
                timeout=2.0
            )
            if resp.status_code >= 300:
                self._warn(
                    f"http-{event_type}",
                    f"EventDispatcher: backend rejected {event_type} "
                    f"(HTTP {resp.status_code}): {resp.text[:200]}"
                )
            elif event_type == "DECISION":
                logger.debug("EventDispatcher: DECISION delivered to backend")
        except requests.exceptions.RequestException as e:
            # Backend might be down; warn (rate-limited) instead of failing silently
            self._warn(
                f"conn-{event_type}",
                f"EventDispatcher: could not deliver {event_type} to {self.backend_url}: {e}"
            )
        except Exception as e:
            # e.g. JSON serialization errors in the payload
            self._warn(f"err-{event_type}", f"EventDispatcher POST failed for {event_type}: {e}")

    def stop(self):
        self.running = False
        try:
            self.queue.put_nowait({"type": "STOP", "data": {}})
        except Exception:
            pass
        if self.thread:
            if hasattr(self.thread, 'join'):
                try:
                    self.thread.join(timeout=0.2)
                except Exception:
                    pass
            elif hasattr(hub, 'kill'):
                try:
                    hub.kill(self.thread)
                except Exception:
                    pass
