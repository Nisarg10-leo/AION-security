"""Local verification budgets shared by the CORTEX entry points."""

import os
import stat
from pathlib import Path

MAX_JSON_BYTES = 512 * 1024
MAX_TURTLE_BYTES = 256 * 1024
MAX_TRIPLES = 6000
MAX_DECLARATIONS = 256
MAX_BATCH_RECORDS = 256
MAX_REFERENCE_IDS = 64
MAX_DIAGNOSTICS = 128
MAX_REGISTERED_SNAPSHOTS = 256
MAX_SNAPSHOT_RECORDS = 4096
MAX_CORPUS_BYTES = 8 * 1024 * 1024


class LimitExceeded(ValueError):
    pass


def check_size(data: str | bytes, limit: int) -> None:
    if len(data) > limit or (isinstance(data, str) and len(data.encode("utf-8")) > limit):
        raise LimitExceeded(f"input exceeds {limit} bytes")


def read_bounded(path: Path, limit: int) -> bytes:
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise OSError(f"{path.name}: expected a regular file within the adapter")
        data = stream.read(limit + 1)
    check_size(data, limit)
    return data
