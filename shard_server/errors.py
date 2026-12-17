"""API error type shared by the service layer and the HTTP adapter."""
from __future__ import annotations


class ApiError(Exception):
    """A request failure with an HTTP status and a stable machine code.

    ``code`` values are the ``Error.code`` enum in ``docs/shard_backend_v3.yaml``.
    ``message`` is safe to show to a client: it never contains a shard, a token,
    or another license's data.
    """

    def __init__(self, status: int, code: str, message: str, *,
                 retry_after: int | None = None) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.retry_after = retry_after


def bad_request(message: str) -> ApiError:
    return ApiError(400, "malformed_request", message)
