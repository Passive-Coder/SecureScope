"""Shared pytest configuration.

OSV.dev lookups are forced offline during tests so the suite is deterministic
and never depends on live network advisories. A dedicated network test opts
back in explicitly.
"""

import os

os.environ.setdefault("SECURESCOPE_OFFLINE", "1")
