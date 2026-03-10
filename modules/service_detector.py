"""
SecureScan Service Detection Module

Identifies running services on open ports and detects versions.
"""

import socket
import ssl
import re
from typing import Dict, Optional, Tuple
from datetime import datetime


class ServiceDetector:
    """
    Service detection and version identification for various protocols.
    """
    
    # Service signatures for banner analysis
    SERVICE_SIGNATURES = {
        'SSH': {
            'patterns': [r'SSH-([\d.]+)-([\w\d_]+)', r'OpenSSH_([\w.]+)'],
            'default_port': 22
        },
        'HTTP': {
            'patterns': [r'Server:\s*([\w\d/._]+)', r'Apache/([\d.]+)', r'nginx/([\d.]+)', r'Microsoft-IIS/([\d.]+)'],
            'default_port': 80
        },
        'HTTPS': {
            'patterns': [r'Server:\s*([\w\d/._]+)', r'Apache/([\d.]+)', r'nginx/([\d.]+)'],
            'default_port': 443
        },
        'FTP': {
            'patterns': [r'([\w]+) FTP Server', r'vsFTPd ([\d.]+)', r'FileZilla Server ([\d.]+)'],
            'default_port': 21
        },
        'SMTP': {
            'patterns': [r'([\w]+) SMTP', r'Postfix', r'Exim ([\d.]+)', r'Exchange ([\d.]+)'],
            'default_port': 25
        },
        'MySQL': {
            'patterns': [r'([\d.]+)-([\w\d]+)', r'MySQL'],
            'default_port': 3306
        },
        'PostgreSQL': {
            'patterns': [r'PostgreSQL ([\d.]+)', r'PGSQL'],
            'default_port': 5432
        },
        'SMB': {
            'patterns': [r'Samba ([\d.]+)', r'Windows ([\d.]+)', r'SMB'],
            'default_port': 445
        },
        'Telnet': {
            'patterns': [r'telnet', r'login:', r'username:'],
            'default_port': 23
        },
        'DNS': {
            'patterns': [r'Bind ([\d.]+)', r'named', r'DNS'],
            'default_port': 53
        },
        'SNMP': {
            'patterns': [r'SNMP', r'public', r'private'],
            'default_port': 161
        },
        'NTP': {
            'patterns': [r'NTP', r'ntp'],
            'default_port': 123
        },
        'RDP': {
            'patterns': [r'RDP', r'Terminal Server', r'Remote Desktop'],
            'default_port': 3389
        },
        'Tomcat': {
            'patterns': [r'Apache-Coyote', r'Tomcat', r'JBoss'],
            'default_port': 8080
        }
    }
    
    def __init__(self, timeout: int = 5, logger=None):
        """
        Initialize service detector.
        
        Args:
            timeout: Connection timeout
            logger: Logger instance
        """
        self.timeout = timeout
        self.logger = logger
    
    def detect_service(self, host: str, port: int, protocol: str = 'tcp',
                      banner: Optional[str] = None) -> Dict:
        """
        Detect service running on a port.
        
        Args:
            host: Target IP
            port: Port number
            protocol: Protocol (tcp/udp)
            banner: Existing banner if available
        
        Returns:
            Service detection results
        """
        result = {
            'host': host,
            'port': port,
            'protocol': protocol,
            'service_name': 'Unknown',
            'service_version': None,
            'service_details': {},
            'detected_at': datetime.now().isoformat()
        }
        
        # Try to get banner if not provided
        if not banner:
            banner = self._grab_banner(host, port, protocol)
        
        if banner:
            result['banner'] = banner[:500]  # Limit banner size
            
            # Analyze banner for service detection
            service_info = self._analyze_banner(banner, port)
            result.update(service_info)
        
        # Protocol-specific detection
        if port == 443 or port == 8443:
            ssl_info = self._detect_ssl_tls(host, port)
            if ssl_info:
                result['ssl_info'] = ssl_info
        
        if port == 80 or port == 8080:
            http_info = self._detect_http_service(host, port)
            if http_info:
                result.update(http_info)
        
        if port == 22:
            ssh_info = self._detect_ssh_service(host, port)
            if ssh_info:
                result.update(ssh_info)
        
        if port == 3306:
            mysql_info = self._detect_mysql_service(host, port)
            if mysql_info:
                result.update(mysql_info)
        
        return result
    
    def _grab_banner(self, host: str, port: int, protocol: str = 'tcp') -> Optional[str]:
        """
        Grab service banner.
        
        Args:
            host: Target IP
            port: Port number
            protocol: Protocol
        
        Returns:
            Banner string or None
        """
        try:
            if protocol == 'tcp':
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(self.timeout)
                sock.connect((host, port))
                
                # Send appropriate probe
                probe = self._get_probe(port)
                if probe:
                    sock.send(probe)
                
                # Receive banner
                sock.settimeout(2)
                banner = sock.recv(1024)
                sock.close()
                
                return banner.decode('utf-8', errors='ignore').strip()
            
            elif protocol == 'udp':
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.settimeout(self.timeout)
                
                probe = self._get_probe(port)
                sock.sendto(probe, (host, port))
                
                banner, _ = sock.recvfrom(1024)
                sock.close()
                
                return banner.decode('utf-8', errors='ignore').strip()
        
        except Exception as e:
            if self.logger:
                self.logger.debug(f"Banner grab error for {host}:{port}: {e}")
        
        return None
    
    def _get_probe(self, port: int) -> Optional[bytes]:
        """
        Get probe for a port.
        
        Args:
            port: Port number
        
        Returns:
            Probe bytes
        """
        probes = {
            21: b"",  # FTP sends banner first
            22: b"",  # SSH sends banner first
            25: b"EHLO test\r\n",
            80: b"GET / HTTP/1.1\r\nHost: test\r\n\r\n",
            110: b"",  # POP3 sends banner first
            143: b"",  # IMAP sends banner first
            443: b"\x16\x03\x01\x00\xa5\x01\x00\x00\xa1\x03\x03",  # TLS
            3306: b"\x3a\x00\x00\x00\x0a\x35\x2e\x35\x2e\x35\x00",
            5432: b"\x00\x00\x00\x08\x04\xd2\x16\x2f",
        }
        
        return probes.get(port)
    
    def _analyze_banner(self, banner: str, port: int) -> Dict:
        """
        Analyze banner to identify service.
        
        Args:
            banner: Service banner
            port: Port number
        
        Returns:
            Service information
        """
        result = {
            'service_name': 'Unknown',
            'service_version': None
        }
        
        banner_lower = banner.lower()
        
        # Check against signatures
        for service, info in self.SERVICE_SIGNATURES.items():
            for pattern in info['patterns']:
                match = re.search(pattern, banner, re.IGNORECASE)
                if match:
                    result['service_name'] = service
                    if len(match.groups()) > 0:
                        result['service_version'] = match.group(1)
                    return result
        
        # Port-based fallback
        for service, info in self.SERVICE_SIGNATURES.items():
            if info['default_port'] == port:
                result['service_name'] = service
                return result
        
        return result
    
    def _detect_ssl_tls(self, host: str, port: int) -> Optional[Dict]:
        """
        Detect SSL/TLS certificate information.
        
        Args:
            host: Target IP
            port: Port number
        
        Returns:
            SSL/TLS information
        """
        try:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            
            with socket.create_connection((host, port), timeout=self.timeout) as sock:
                with context.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
                    cipher = ssock.cipher()
                    version = ssock.version()
                    
                    return {
                        'ssl_version': version,
                        'cipher': cipher[0] if cipher else None,
                        'certificate': {
                            'subject': cert.get('subject'),
                            'issuer': cert.get('issuer'),
                            'not_after': cert.get('notAfter'),
                            'not_before': cert.get('notBefore'),
                            'serial_number': cert.get('serialNumber'),
                        } if cert else None
                    }
        
        except Exception as e:
            if self.logger:
                self.logger.debug(f"SSL detection error for {host}:{port}: {e}")
        
        return None
    
    def _detect_http_service(self, host: str, port: int) -> Optional[Dict]:
        """
        Detect HTTP service details.
        
        Args:
            host: Target IP
            port: Port number
        
        Returns:
            HTTP service information
        """
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            sock.connect((host, port))
            
            # Send HTTP request
            request = f"GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: SecureScan/1.0\r\n\r\n"
            sock.send(request.encode())
            
            # Receive response
            response = sock.recv(2048).decode('utf-8', errors='ignore')
            sock.close()
            
            result = {'service_name': 'HTTP'}
            
            # Parse Server header
            server_match = re.search(r'Server:\s*(.+?)\r\n', response, re.IGNORECASE)
            if server_match:
                result['server'] = server_match.group(1).strip()
                
                # Extract version
                version_match = re.search(r'([\w]+)/([\d.]+)', result['server'])
                if version_match:
                    result['service_name'] = version_match.group(1)
                    result['service_version'] = version_match.group(2)
            
            # Check for redirects
            if 'Location:' in response:
                location_match = re.search(r'Location:\s*(.+?)\r\n', response, re.IGNORECASE)
                if location_match:
                    result['redirect'] = location_match.group(1).strip()
            
            return result
        
        except Exception as e:
            if self.logger:
                self.logger.debug(f"HTTP detection error for {host}:{port}: {e}")
        
        return None
    
    def _detect_ssh_service(self, host: str, port: int) -> Optional[Dict]:
        """
        Detect SSH service details.
        
        Args:
            host: Target IP
            port: Port number
        
        Returns:
            SSH service information
        """
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            sock.connect((host, port))
            
            # SSH sends banner first
            banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
            sock.close()
            
            result = {'service_name': 'SSH'}
            
            # Parse SSH banner
            match = re.search(r'SSH-([\d.]+)-([\w\d_]+)', banner)
            if match:
                result['ssh_protocol'] = match.group(1)
                result['ssh_software'] = match.group(2)
                
                # Extract version from software
                version_match = re.search(r'OpenSSH_([\w.]+)', banner)
                if version_match:
                    result['service_version'] = version_match.group(1)
            
            return result
        
        except Exception as e:
            if self.logger:
                self.logger.debug(f"SSH detection error for {host}:{port}: {e}")
        
        return None
    
    def _detect_mysql_service(self, host: str, port: int) -> Optional[Dict]:
        """
        Detect MySQL service details.
        
        Args:
            host: Target IP
            port: Port number
        
        Returns:
            MySQL service information
        """
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            sock.connect((host, port))
            
            # MySQL sends greeting first
            greeting = sock.recv(1024)
            sock.close()
            
            if len(greeting) > 5:
                # Parse MySQL greeting
                result = {'service_name': 'MySQL'}
                
                # Extract version from greeting
                # MySQL protocol: first byte is protocol version
                protocol_version = greeting[0]
                result['mysql_protocol_version'] = protocol_version
                
                # Version string follows
                try:
                    version_end = greeting.index(b'\x00', 1)
                    version_str = greeting[1:version_end].decode('utf-8', errors='ignore')
                    result['service_version'] = version_str
                except:
                    pass
                
                return result
        
        except Exception as e:
            if self.logger:
                self.logger.debug(f"MySQL detection error for {host}:{port}: {e}")
        
        return None
    
    def detect_all_services(self, host: str, open_ports: list) -> list:
        """
        Detect services on all open ports.
        
        Args:
            host: Target IP
            open_ports: List of open port dictionaries
        
        Returns:
            List of service detection results
        """
        results = []
        
        for port_info in open_ports:
            port = port_info.get('port_number')
            protocol = port_info.get('protocol', 'tcp')
            banner = port_info.get('banner')
            
            service_info = self.detect_service(host, port, protocol, banner)
            results.append(service_info)
        
        return results
