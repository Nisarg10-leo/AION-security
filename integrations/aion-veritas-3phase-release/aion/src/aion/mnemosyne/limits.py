"""Reference-store budgets for parsed and committed temporal data."""

from aion.cortex.limits import MAX_JSON_BYTES

MAX_REQUEST_BYTES = MAX_JSON_BYTES
MAX_LOG_BYTES = 8 * 1024 * 1024
MAX_VIEW_BYTES = 16 * 1024 * 1024
MAX_COMMITS = 512
MAX_EVENTS = 4096
MAX_OPERATIONS = 256
