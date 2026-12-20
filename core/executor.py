"""Serialized background task executor keeping blocking OS operations off the UI thread."""

from __future__ import annotations

from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from typing import TypeVar

T = TypeVar("T")


class TaskExecutor:
    """Single-worker FIFO executor for serialized OS/IPC operations."""

    def __init__(self, thread_name_prefix: str = "veil-ops") -> None:
        self._pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix=thread_name_prefix)
        self._closed = False

    def submit(self, fn: Callable[..., T], *args: object, **kwargs: object) -> Future[T]:
        if self._closed:
            raise RuntimeError("TaskExecutor has been shut down")
        return self._pool.submit(fn, *args, **kwargs)

    def shutdown(self, *, wait: bool = True, cancel_futures: bool = False) -> None:
        if self._closed:
            return
        self._closed = True
        self._pool.shutdown(wait=wait, cancel_futures=cancel_futures)
