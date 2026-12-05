"""cyberseal-scan: a free website security headers, TLS and cookie checker.

Built and maintained by Cyber Seal Infosec Solutions (https://www.thecyberseal.com).
"""

from .scanner import scan, ScanResult, Finding

__version__ = "0.1.0"
__all__ = ["scan", "ScanResult", "Finding", "__version__"]
