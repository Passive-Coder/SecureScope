"""DAST (Dynamic Application Security Testing) engine for SecureScope.

Provides Docker-based sandboxed execution and Nuclei-driven vulnerability
scanning as an optional stage in the 7-stage pipeline.
"""

from .controller import run_dast_scan

__all__ = ["run_dast_scan"]
