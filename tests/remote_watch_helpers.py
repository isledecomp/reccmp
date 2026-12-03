"""Helpers to support running the file watcher "scenarios" without blocking in real time."""

import asyncio
import contextlib
import os
import selectors
import shutil
from collections.abc import AsyncGenerator, Awaitable, Callable
from pathlib import Path
from reccmp.remote.watch import WatchEvent


class FakeClockSelector(selectors.DefaultSelector):
    # pylint: disable=too-many-ancestors
    # DefaultSelector has many ancestors already, and this is one over the limit.

    def __init__(self):
        super().__init__()
        self.now = 0.0

    def select(self, timeout=None):
        if timeout is None:
            raise RuntimeError("Scenario is waiting with nothing scheduled")

        self.now += timeout

        if self.now > 600.0:
            raise RuntimeError("Scenario did not finish within the fake time limit")

        return super().select(0)


class FakeClockLoop(asyncio.SelectorEventLoop):
    def __init__(self):
        self.clock = FakeClockSelector()
        super().__init__(self.clock)

    def time(self) -> float:
        return self.clock.now

    def run_in_executor(self, _, func, *args):  # type: ignore[override]
        """Any threads created by the scenario need to run inline
        or else we will have to wait in real time for them to finish."""
        future = self.create_future()
        try:
            future.set_result(func(*args))
        except Exception as e:  # pylint: disable=broad-exception-caught
            future.set_exception(e)
        return future


class DiskTarget:
    """Mini-abstraction for project-dependent paths to help tests read better."""

    def __init__(self, root: Path):
        self.exe = root / "build" / "ISLE.EXE"
        self.pdb = root / "build" / "ISLE.PDB"
        self.csv = root / "project" / "isle.csv"
        self.code = root / "project" / "src" / "isle.cpp"

        # Write the code first so the mtimes are set naturally for a
        # project that was just compiled.
        for path in (self.code, self.csv, self.exe, self.pdb):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("")

    def set_mtime(self, path: Path, seconds: int):
        os.utime(path, (seconds, seconds))

    def write(self, path: Path, text: str):
        path.write_text(text)

    def unlink(self, path: Path):
        path.unlink()

    def replace(self, src: Path, dst: Path):
        os.replace(src, dst)

    def mkdir(self, path: Path):
        path.mkdir()

    def rmtree(self, path: Path):
        shutil.rmtree(path)


class Events:
    def __init__(self, stream: AsyncGenerator[WatchEvent, None]):
        self.stream = stream
        self.pending: asyncio.Task[WatchEvent] | None = None

    def _request(self) -> asyncio.Task[WatchEvent]:
        """Returns the next unhandled event from the watcher."""
        if self.pending is None:
            self.pending = asyncio.ensure_future(anext(self.stream))

        return self.pending

    async def next(self) -> WatchEvent:
        """Block in fake time until the next watcher event appears."""
        event = await self._request()
        self.pending = None
        return event

    async def after(self, seconds: float) -> WatchEvent | None:
        """Fast forward by `seconds` and return the first event that occurred, if any."""
        done, _ = await asyncio.wait({self._request()}, timeout=seconds)
        if not done:
            return None
        return await self.next()

    async def close(self):
        if self.pending is not None:
            self.pending.cancel()
            with contextlib.suppress(asyncio.CancelledError, StopAsyncIteration):
                await self.pending


Scenario = Callable[[Events], Awaitable[None]]


def run_scenario(source: AsyncGenerator[WatchEvent, None], scenario: Scenario):
    """Runs the scenario against the given event stream on the fake clock."""

    async def run():
        async with contextlib.aclosing(source) as stream:
            events = Events(stream)
            try:
                await scenario(events)
            finally:
                await events.close()

    with asyncio.Runner(loop_factory=FakeClockLoop) as runner:
        runner.run(run())
