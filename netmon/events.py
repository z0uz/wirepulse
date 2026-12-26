"""In-process publish/subscribe bus used to push live updates to SSE clients.

Publishers (capture/detection engine) never block: each subscriber gets a small bounded queue
and slow consumers simply miss events (the dashboard also re-syncs from /api/full-stats).
"""
import queue
import threading


class EventBus:
    def __init__(self, max_queue=100):
        self.max_queue = max_queue
        self._subscribers = set()
        self._lock = threading.Lock()

    def subscribe(self):
        q = queue.Queue(maxsize=self.max_queue)
        with self._lock:
            self._subscribers.add(q)
        return q

    def unsubscribe(self, q):
        with self._lock:
            self._subscribers.discard(q)

    def subscriber_count(self):
        with self._lock:
            return len(self._subscribers)

    def publish(self, kind, data):
        """Publish an event to all subscribers without blocking."""
        with self._lock:
            subscribers = list(self._subscribers)
        for q in subscribers:
            try:
                q.put_nowait((kind, data))
            except queue.Full:
                pass


bus = EventBus()
