"""
SecureScan Database Module

Manages SQLite database for storing scan results, hosts, services, and vulnerabilities.
"""

import sqlite3
import json
import os
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Optional, Any
from contextlib import contextmanager


class SecureScanDatabase:
    """
    Database manager for SecureScan.
    Handles all database operations with proper connection management.
    """
    
    def __init__(self, db_path: str = "db/securescan.db", wal_mode: bool = True):
        """
        Initialize database connection.
        
        Args:
            db_path: Path to SQLite database file
            wal_mode: Enable Write-Ahead Logging for better concurrency
        """
        self.db_path = db_path
        self.wal_mode = wal_mode
        
        # Create database directory
        os.makedirs(os.path.dirname(db_path), exist_ok=True)
        
        # Initialize database
        self._init_database()
    
    @contextmanager
    def _get_connection(self):
        """Context manager for database connections."""
        conn = sqlite3.connect(self.db_path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        
        if self.wal_mode:
            conn.execute("PRAGMA journal_mode=WAL")
        
        try:
            yield conn
        finally:
            conn.close()
    
    def _init_database(self):
        """Initialize database schema."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            
            # Create scans table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_name TEXT NOT NULL,
                    target TEXT NOT NULL,
                    scan_type TEXT NOT NULL,
                    status TEXT DEFAULT 'pending',
                    start_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    end_time TIMESTAMP,
                    duration REAL,
                    total_hosts INTEGER DEFAULT 0,
                    total_vulnerabilities INTEGER DEFAULT 0,
                    critical_count INTEGER DEFAULT 0,
                    high_count INTEGER DEFAULT 0,
                    medium_count INTEGER DEFAULT 0,
                    low_count INTEGER DEFAULT 0,
                    config TEXT,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            
            # Create hosts table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS hosts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id INTEGER NOT NULL,
                    ip_address TEXT NOT NULL,
                    hostname TEXT,
                    mac_address TEXT,
                    os_name TEXT,
                    os_version TEXT,
                    status TEXT DEFAULT 'up',
                    response_time REAL,
                    discovered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
                )
            """)
            
            # Create ports table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS ports (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    host_id INTEGER NOT NULL,
                    port_number INTEGER NOT NULL,
                    protocol TEXT DEFAULT 'tcp',
                    state TEXT NOT NULL,
                    service_name TEXT,
                    service_version TEXT,
                    banner TEXT,
                    discovered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (host_id) REFERENCES hosts(id) ON DELETE CASCADE
                )
            """)
            
            # Create vulnerabilities table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS vulnerabilities (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    port_id INTEGER NOT NULL,
                    cve_id TEXT,
                    title TEXT NOT NULL,
                    description TEXT,
                    severity TEXT NOT NULL,
                    cvss_score REAL,
                    cvss_vector TEXT,
                    exploit_available BOOLEAN DEFAULT FALSE,
                    exploit_maturity TEXT,
                    remediation TEXT,
                    references TEXT,
                    discovered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (port_id) REFERENCES ports(id) ON DELETE CASCADE
                )
            """)
            
            # Create attack_surface table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS attack_surface (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    host_id INTEGER NOT NULL,
                    category TEXT NOT NULL,
                    service_count INTEGER DEFAULT 0,
                    risk_score REAL DEFAULT 0.0,
                    details TEXT,
                    FOREIGN KEY (host_id) REFERENCES hosts(id) ON DELETE CASCADE
                )
            """)
            
            # Create audit_log table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS audit_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    action TEXT NOT NULL,
                    user TEXT,
                    details TEXT,
                    ip_address TEXT,
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            
            # Create indexes for better performance
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_scans_target ON scans(target)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_scans_status ON scans(status)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_hosts_scan_id ON hosts(scan_id)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_hosts_ip ON hosts(ip_address)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_ports_host_id ON ports(host_id)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_vulns_port_id ON vulnerabilities(port_id)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_vulns_severity ON vulnerabilities(severity)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_vulns_cve ON vulnerabilities(cve_id)")
            
            conn.commit()
    
    # Scan operations
    def create_scan(self, scan_name: str, target: str, scan_type: str, 
                   config: Optional[Dict] = None) -> int:
        """Create a new scan record."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO scans (scan_name, target, scan_type, status, config)
                VALUES (?, ?, ?, 'running', ?)
            """, (scan_name, target, scan_type, json.dumps(config) if config else None))
            conn.commit()
            return cursor.lastrowid
    
    def update_scan_status(self, scan_id: int, status: str, 
                          duration: Optional[float] = None):
        """Update scan status."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            if duration:
                cursor.execute("""
                    UPDATE scans SET status = ?, duration = ?, end_time = CURRENT_TIMESTAMP
                    WHERE id = ?
                """, (status, duration, scan_id))
            else:
                cursor.execute("""
                    UPDATE scans SET status = ? WHERE id = ?
                """, (status, scan_id))
            conn.commit()
    
    def update_scan_stats(self, scan_id: int, total_hosts: int = 0,
                         total_vulns: int = 0, critical: int = 0,
                         high: int = 0, medium: int = 0, low: int = 0):
        """Update scan statistics."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                UPDATE scans SET 
                    total_hosts = ?,
                    total_vulnerabilities = ?,
                    critical_count = ?,
                    high_count = ?,
                    medium_count = ?,
                    low_count = ?
                WHERE id = ?
            """, (total_hosts, total_vulns, critical, high, medium, low, scan_id))
            conn.commit()
    
    def get_scan(self, scan_id: int) -> Optional[Dict]:
        """Get scan by ID."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM scans WHERE id = ?", (scan_id,))
            row = cursor.fetchone()
            return dict(row) if row else None
    
    def get_all_scans(self, limit: int = 100) -> List[Dict]:
        """Get all scans."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                SELECT * FROM scans ORDER BY created_at DESC LIMIT ?
            """, (limit,))
            return [dict(row) for row in cursor.fetchall()]
    
    # Host operations
    def add_host(self, scan_id: int, ip_address: str, hostname: Optional[str] = None,
                mac_address: Optional[str] = None, os_name: Optional[str] = None,
                os_version: Optional[str] = None, response_time: Optional[float] = None) -> int:
        """Add a discovered host."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO hosts (scan_id, ip_address, hostname, mac_address, 
                                 os_name, os_version, response_time)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (scan_id, ip_address, hostname, mac_address, os_name, os_version, response_time))
            conn.commit()
            return cursor.lastrowid
    
    def get_hosts_by_scan(self, scan_id: int) -> List[Dict]:
        """Get all hosts for a scan."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM hosts WHERE scan_id = ?", (scan_id,))
            return [dict(row) for row in cursor.fetchall()]
    
    # Port operations
    def add_port(self, host_id: int, port_number: int, protocol: str,
                state: str, service_name: Optional[str] = None,
                service_version: Optional[str] = None,
                banner: Optional[str] = None) -> int:
        """Add a discovered port."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO ports (host_id, port_number, protocol, state,
                                 service_name, service_version, banner)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (host_id, port_number, protocol, state, service_name, service_version, banner))
            conn.commit()
            return cursor.lastrowid
    
    def get_ports_by_host(self, host_id: int) -> List[Dict]:
        """Get all ports for a host."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM ports WHERE host_id = ?", (host_id,))
            return [dict(row) for row in cursor.fetchall()]
    
    # Vulnerability operations
    def add_vulnerability(self, port_id: int, cve_id: Optional[str],
                         title: str, description: Optional[str],
                         severity: str, cvss_score: Optional[float] = None,
                         cvss_vector: Optional[str] = None,
                         exploit_available: bool = False,
                         exploit_maturity: Optional[str] = None,
                         remediation: Optional[str] = None,
                         references: Optional[str] = None) -> int:
        """Add a vulnerability finding."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO vulnerabilities 
                (port_id, cve_id, title, description, severity, cvss_score,
                 cvss_vector, exploit_available, exploit_maturity, remediation, references)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (port_id, cve_id, title, description, severity, cvss_score,
                  cvss_vector, exploit_available, exploit_maturity, remediation, references))
            conn.commit()
            return cursor.lastrowid
    
    def get_vulnerabilities_by_scan(self, scan_id: int, 
                                   severity: Optional[str] = None) -> List[Dict]:
        """Get vulnerabilities for a scan."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            if severity:
                cursor.execute("""
                    SELECT v.* FROM vulnerabilities v
                    JOIN ports p ON v.port_id = p.id
                    JOIN hosts h ON p.host_id = h.id
                    WHERE h.scan_id = ? AND v.severity = ?
                    ORDER BY v.cvss_score DESC
                """, (scan_id, severity))
            else:
                cursor.execute("""
                    SELECT v.* FROM vulnerabilities v
                    JOIN ports p ON v.port_id = p.id
                    JOIN hosts h ON p.host_id = h.id
                    WHERE h.scan_id = ?
                    ORDER BY v.cvss_score DESC
                """, (scan_id,))
            return [dict(row) for row in cursor.fetchall()]
    
    def get_vulnerability_stats(self, scan_id: int) -> Dict:
        """Get vulnerability statistics for a scan."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                SELECT severity, COUNT(*) as count FROM vulnerabilities v
                JOIN ports p ON v.port_id = p.id
                JOIN hosts h ON p.host_id = h.id
                WHERE h.scan_id = ?
                GROUP BY severity
            """, (scan_id,))
            return {row['severity']: row['count'] for row in cursor.fetchall()}
    
    # Attack surface operations
    def add_attack_surface(self, host_id: int, category: str,
                          service_count: int = 0, risk_score: float = 0.0,
                          details: Optional[Dict] = None) -> int:
        """Add attack surface analysis."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO attack_surface (host_id, category, service_count, risk_score, details)
                VALUES (?, ?, ?, ?, ?)
            """, (host_id, category, service_count, risk_score, json.dumps(details) if details else None))
            conn.commit()
            return cursor.lastrowid
    
    # Audit log operations
    def add_audit_log(self, action: str, user: Optional[str] = None,
                     details: Optional[Dict] = None, ip_address: Optional[str] = None):
        """Add audit log entry."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO audit_log (action, user, details, ip_address)
                VALUES (?, ?, ?, ?)
            """, (action, user, json.dumps(details) if details else None, ip_address))
            conn.commit()
    
    def get_audit_logs(self, limit: int = 100) -> List[Dict]:
        """Get recent audit logs."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                SELECT * FROM audit_log ORDER BY timestamp DESC LIMIT ?
            """, (limit,))
            return [dict(row) for row in cursor.fetchall()]
    
    # Utility methods
    def get_full_scan_results(self, scan_id: int) -> Dict:
        """Get complete scan results with all related data."""
        scan = self.get_scan(scan_id)
        if not scan:
            return {}
        
        hosts = self.get_hosts_by_scan(scan_id)
        for host in hosts:
            host['ports'] = self.get_ports_by_host(host['id'])
            for port in host['ports']:
                port['vulnerabilities'] = []
        
        vulns = self.get_vulnerabilities_by_scan(scan_id)
        
        return {
            'scan': scan,
            'hosts': hosts,
            'vulnerabilities': vulns,
            'vulnerability_stats': self.get_vulnerability_stats(scan_id)
        }
    
    def delete_scan(self, scan_id: int):
        """Delete a scan and all related data."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
            conn.commit()
