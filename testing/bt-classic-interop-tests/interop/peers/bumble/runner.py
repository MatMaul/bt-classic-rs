"""A started peer session and the hooks needed to finish it."""

import asyncio
from dataclasses import dataclass
from typing import Callable


@dataclass
class Runner:
    """A role-specific session running as one or more background tasks.

    ``done`` reports whether the session reached its success condition,
    ``publish`` writes the role's result fields, and ``error`` returns the
    failure to report, if any. All three run in the supervisor's event loop.
    """

    tasks: list[asyncio.Task]
    done: Callable[[], bool]
    publish: Callable[[], None]
    error: Callable[[], str | None]
    needs_rust_ready: bool = False

    def cancel(self) -> None:
        """Cancels any task that is still running."""
        for task in self.tasks:
            if not task.done():
                task.cancel()
