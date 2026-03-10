"""
SecureScan - Network Security Assessment and Vulnerability Analysis Platform

This package contains all the core modules for SecureScan.
"""

__version__ = "1.0.0"
__author__ = "SecureScan Team"

from .host_discovery import HostDiscovery
from .port_scanner import PortScanner
from .service_detector import ServiceDetector
from .vulnerability_analyzer import VulnerabilityAnalyzer
from .attack_surface_analyzer import AttackSurfaceAnalyzer
from .risk_prioritizer import RiskPrioritizer
from .report_generator import ReportGenerator
from .logger import SecureScanLogger

__all__ = [
    "HostDiscovery",
    "PortScanner",
    "ServiceDetector",
    "VulnerabilityAnalyzer",
    "AttackSurfaceAnalyzer",
    "RiskPrioritizer",
    "ReportGenerator",
    "SecureScanLogger",
]
