"""CodeGuard - Automated Security Code Scanner (SAST)."""

__version__ = "1.0.0"

from .models import Finding, ScanResult, Severity  # noqa: E402
# from .scanner import scan_path  # noqa: E402

__all__ = ["Finding", "ScanResult", "Severity", "scan_path", "__version__"]
