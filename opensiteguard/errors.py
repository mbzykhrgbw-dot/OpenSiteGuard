"""Public errors are safe to display, even when the underlying exception is not."""
from enum import Enum


class Code(str, Enum):
    CONFIG = "config-invalid"
    TARGET = "invalid-target"
    AUTH = "authorization-required"
    LIMIT = "limit-exceeded"
    CANCEL = "cancelled"
    IO = "unreadable-input"
    NETWORK = "fetch-failed"
    MANIFEST = "inventory-incomplete"
    OSV = "osv-incomplete"
    OUTPUT = "output-failed"


MESSAGES = {
    Code.CONFIG: "Invalid configuration or budget.",
    Code.TARGET: "Expected a supported target.",
    Code.AUTH: "Explicit authorization required.",
    Code.LIMIT: "Scan limit reached. Coverage is incomplete.",
    Code.CANCEL: "Scan cancelled.",
    Code.IO: "Could not read the entire input.",
    Code.NETWORK: "A requested resource was unavailable.",
    Code.MANIFEST: "Some dependencies could not be inventoried.",
    Code.OSV: "Online dependency coverage is incomplete.",
    Code.OUTPUT: "Cannot create report. Choose a new writable file.",
}


class ScanError(ValueError):
    def __init__(self, code: Code):
        self.code = code
        super().__init__(MESSAGES[code])
