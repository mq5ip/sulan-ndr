"""Lightweight daemon-thread scheduler for periodic background jobs."""
from __future__ import annotations

import dataclasses
import logging
import random
import threading
import time as _time
from datetime import timedelta
from typing import Any, Callable

from .time import to_iso, utcnow

logger = logging.getLogger("ndr.scheduler")


@dataclasses.dataclass
class Job:
    name: str
    func: Callable[[], Any]
    interval_seconds: float
    initial_delay: float | None = None
    jitter: float = 0.0
    next_run_mono: float = 0.0
    last_run_at: Any = None
    last_finished_at: Any = None
    last_status: str | None = None
    last_error: str | None = None
    last_duration_ms: float | None = None
    run_count: int = 0
    running: bool = False


class Scheduler:
    def __init__(self, tick_seconds: float = 0.25) -> None:
        self._jobs: dict[str, Job] = {}
        self._lock = threading.RLock()
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._tick = tick_seconds

    # -- registration -------------------------------------------------------
    def register(
        self,
        name: str,
        func: Callable[[], Any],
        interval_seconds: float,
        *,
        initial_delay: float | None = None,
        jitter: float = 0.0,
    ) -> Job:
        if not callable(func):
            raise TypeError("scheduler job func must be callable")
        interval = float(interval_seconds)
        if interval <= 0:
            raise ValueError("interval_seconds must be > 0")
        first = float(initial_delay) if initial_delay is not None else interval
        with self._lock:
            now = _time.monotonic()
            job = Job(
                name=name,
                func=func,
                interval_seconds=interval,
                initial_delay=None if initial_delay is None else float(initial_delay),
                jitter=float(jitter or 0.0),
                next_run_mono=now + max(0.0, first),
            )
            self._jobs[name] = job
            return job

    def unregister(self, name: str) -> None:
        with self._lock:
            self._jobs.pop(name, None)

    def has_job(self, name: str) -> bool:
        with self._lock:
            return name in self._jobs

    # -- lifecycle ----------------------------------------------------------
    def start(self) -> None:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop.clear()
            now = _time.monotonic()
            for job in self._jobs.values():
                if job.next_run_mono <= 0:
                    first = job.initial_delay if job.initial_delay is not None else job.interval_seconds
                    job.next_run_mono = now + max(0.0, first)
            self._thread = threading.Thread(target=self._run, name="ndr-scheduler", daemon=True)
            self._thread.start()
            logger.info("scheduler started with %d job(s)", len(self._jobs))

    def shutdown(self, timeout: float = 2.0) -> None:
        with self._lock:
            thread = self._thread
            self._thread = None
            self._stop.set()
        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout)
            if thread.is_alive():  # pragma: no cover
                logger.warning("scheduler thread did not stop within %.1fs", timeout)

    @property
    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    @property
    def running(self) -> bool:
        return self.is_running

    def list_jobs(self) -> list[dict[str, Any]]:
        now_mono = _time.monotonic()
        now_dt = utcnow()
        out: list[dict[str, Any]] = []
        with self._lock:
            jobs = list(self._jobs.values())
        for job in jobs:
            remaining = job.next_run_mono - now_mono
            next_dt = now_dt + timedelta(seconds=remaining) if self.is_running else None
            out.append(
                {
                    "name": job.name,
                    "interval_seconds": job.interval_seconds,
                    "next_run_at": to_iso(next_dt),
                    "last_run_at": to_iso(job.last_run_at),
                    "last_status": job.last_status,
                    "last_error": job.last_error,
                    "last_duration_ms": job.last_duration_ms,
                    "run_count": job.run_count,
                    "running": job.running,
                }
            )
        return out

    def get_job(self, name: str) -> Job | None:
        with self._lock:
            return self._jobs.get(name)

    def run_now(self, name: str) -> bool:
        """Execute a job synchronously (tests/tools)."""
        with self._lock:
            job = self._jobs.get(name)
        if job is None:
            return False
        self._execute(job)
        return True

    def _execute(self, job: Job) -> None:
        started_wall = utcnow()
        started = _time.monotonic()
        try:
            job.func()
            status, err = "success", None
        except Exception as exc:  # noqa: BLE001 - jobs must never kill the thread
            status, err = "failed", f"{type(exc).__name__}: {exc}"
            logger.exception("scheduler job %s failed", job.name)
        duration_ms = round((_time.monotonic() - started) * 1000.0, 2)
        with self._lock:
            job.last_run_at = started_wall
            job.last_finished_at = utcnow()
            job.last_status = status
            job.last_error = err
            job.last_duration_ms = duration_ms
            job.run_count += 1
            job.running = False
            delay = job.interval_seconds
            if job.jitter:
                delay = delay + random.uniform(-job.jitter, job.jitter)
                delay = max(0.1, delay)
            job.next_run_mono = _time.monotonic() + delay

    def _run(self) -> None:
        while not self._stop.is_set():
            now = _time.monotonic()
            due: list[Job] = []
            with self._lock:
                for job in self._jobs.values():
                    if job.running:
                        continue
                    if job.next_run_mono <= now:
                        job.running = True
                        job.next_run_mono = now + job.interval_seconds  # placeholder while running
                        due.append(job)
            for job in due:
                if self._stop.is_set():
                    with self._lock:
                        job.running = False
                    continue
                self._execute(job)
            self._stop.wait(self._tick)


scheduler = Scheduler()
