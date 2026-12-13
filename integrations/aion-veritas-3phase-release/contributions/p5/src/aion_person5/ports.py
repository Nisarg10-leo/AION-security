"""Internal port matching the pinned D004-A dashboard Runtime."""

from typing import Protocol, TypeVar

Request_contra = TypeVar("Request_contra", contravariant=True)
Response_co = TypeVar("Response_co", covariant=True)


class DashboardRuntime(Protocol[Request_contra, Response_co]):
    """The released runtime accepts dashboard.1 requests and returns responses."""

    def operate(self, request: Request_contra, /) -> Response_co:
        """Execute one validated dashboard request against a local fixture."""
        ...
