# Copyright (c) 2026 The kido authors
# SPDX-License-Identifier: Apache-2.0

"""Structured exception hierarchy for kido_fork."""

from __future__ import annotations

from typing import Any, Sequence


class KidoError(Exception):
    """Base error for Kido SDK operations."""

    def __init__(self, message: str, *, exit_code: int | None = None, stderr: str = "") -> None:
        super().__init__(message)
        self.exit_code = exit_code
        self.stderr = stderr


class ExecTimeoutError(KidoError):
    """Raised when command execution inside a sandbox exceeds its wall timeout."""

    def __init__(self, message: str, *, timeout: float | None = None) -> None:
        super().__init__(message)
        self.timeout = timeout


class DaemonUnavailableError(KidoError):
    """Raised when the kido-d Unix domain socket is absent or unreachable."""


class ValidationError(ValueError, KidoError):
    """Raised when a caller passes an unsafe or malformed sandbox parameter."""


class PartialForkError(KidoError):
    """Raised by fork_many(..., atomic=False) when some forks succeed and others fail.

    The `.batch` attribute holds a ForkBatch (or AsyncForkBatch) containing every
    successfully created sandbox so callers can inspect or destroy them without leaks.
    """

    def __init__(
        self,
        message: str,
        *,
        batch: Any,
        errors: Sequence[BaseException],
    ) -> None:
        super().__init__(message)
        self.batch = batch
        self.errors = list(errors)
