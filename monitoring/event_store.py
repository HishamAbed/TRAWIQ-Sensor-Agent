
import json
import threading
from pathlib import Path


class SecurityEventStore:
    """
    Persistent local storage for TRAWIQ security events.

    Events are stored as JSON Lines (JSONL):
    one JSON event per line.
    """

    def __init__(self, storage_path=None):
        if storage_path is None:
            storage_directory = (
                Path.home() / ".trawiq" / "events"
            )
            storage_path = storage_directory / "security_events.jsonl"

        self.storage_path = Path(storage_path)
        self.lock = threading.Lock()

        self.storage_path.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        self.storage_path.touch(exist_ok=True)

    def append_event(self, event):
        if not isinstance(event, dict):
            raise TypeError("Event must be a dictionary.")

        serialized_event = json.dumps(
            event,
            ensure_ascii=False
        )

        with self.lock:
            with self.storage_path.open(
                "a",
                encoding="utf-8"
            ) as file:
                file.write(serialized_event + "\n")
                file.flush()

    def append_events(self, events):
        if not isinstance(events, list):
            raise TypeError("Events must be a list.")

        if not events:
            return

        serialized_events = []

        for event in events:
            if not isinstance(event, dict):
                raise TypeError(
                    "Every event must be a dictionary."
                )

            serialized_events.append(
                json.dumps(event, ensure_ascii=False)
            )

        with self.lock:
            with self.storage_path.open(
                "a",
                encoding="utf-8"
            ) as file:
                file.write(
                    "\n".join(serialized_events) + "\n"
                )
                file.flush()

    def get_events(self):
        events = []

        with self.lock:
            with self.storage_path.open(
                "r",
                encoding="utf-8"
            ) as file:
                for line_number, line in enumerate(file, 1):
                    if not line.strip():
                        continue

                    try:
                        events.append(json.loads(line))
                    except json.JSONDecodeError as error:
                        raise ValueError(
                            f"Invalid event JSON at line {line_number}"
                        ) from error

        return events

    def get_event_count(self):
        with self.lock:
            with self.storage_path.open(
                "r",
                encoding="utf-8"
            ) as file:
                return sum(
                    1 for line in file if line.strip()
                )

    def get_storage_path(self):
        return str(self.storage_path)

