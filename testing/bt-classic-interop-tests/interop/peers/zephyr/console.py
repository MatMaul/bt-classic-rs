"""Parser for the line-oriented protocol the Zephyr peer app prints."""

import asyncio


class PeerState:
    """Collects the line-oriented protocol emitted by the Zephyr app."""

    def __init__(self) -> None:
        self.ready = asyncio.Event()
        self.done = asyncio.Event()
        self.ready_info: dict[str, str] = {}
        self.fields: dict[str, str] = {}
        self.events: list[str] = []
        self.errors: list[str] = []

    @staticmethod
    def _fields(text: str) -> dict[str, str]:
        fields: dict[str, str] = {}
        for token in text.split():
            key, separator, value = token.partition("=")
            if separator:
                fields[key] = value
        return fields

    def handle(self, line: str) -> None:
        if line.startswith("READY"):
            self.ready_info = self._fields(line[len("READY") :])
            self.ready.set()
        elif line.startswith("EVENT "):
            name = line[len("EVENT ") :].split(maxsplit=1)[0]
            if name:
                self.events.append(name)
                if name in {"encrypted", "paired", "pairing_failed"}:
                    self.fields[name] = "true"
        elif line.startswith("RESULT "):
            for key, value in self._fields(line[len("RESULT ") :]).items():
                self.fields[key] = value
                if key == "done" and value == "true":
                    self.done.set()
        elif line.startswith("ERROR "):
            self.errors.append(line[len("ERROR ") :])
