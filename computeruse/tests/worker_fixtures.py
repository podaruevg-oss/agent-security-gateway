"""Picklable, headless backends for disposable action worker tests only."""

import multiprocessing
import os


_CTX = multiprocessing.get_context("spawn")


class RecordingBackend:
    def __init__(self):
        self._count = _CTX.Value("i", 0)

    @property
    def calls(self):
        return self._count.value

    def reset(self):
        with self._count.get_lock():
            self._count.value = 0

    def perform(self, action):
        with self._count.get_lock():
            self._count.value += 1
        return True


class ContentBackend(RecordingBackend):
    """Record the exact immutable action bytes observed by the child."""

    def __init__(self):
        super().__init__()
        self._content = _CTX.Array('B', 4096)
        self._length = _CTX.Value('i', 0)

    @property
    def content(self):
        return bytes(self._content[:self._length.value])

    def perform(self, action):
        from safety.action_content import canonicalize_action
        _, content = canonicalize_action(action)
        assert len(content) <= 4096
        self._content[:len(content)] = content
        self._length.value = len(content)
        return super().perform(action)


class HungBackend(RecordingBackend):
    def __init__(self):
        super().__init__()
        self.entered = _CTX.Event()
        self.release = _CTX.Event()

    def perform(self, action):
        super().perform(action)
        self.entered.set()
        self.release.wait()  # Test parent terminates this disposable child.
        return True


class CrashBackend(RecordingBackend):
    def perform(self, action):
        super().perform(action)
        os._exit(17)
