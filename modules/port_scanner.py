"""
SecureScan Port Scanner Module

Performs TCP and UDP port scanning with banner collection.
"""

import socket
import threading
from typing import List, Dict, Optional, Tuple
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
import time


class PortScanner:
    """
    Port scanner supporting TCP and UDP scanning with service banner collection.
    """
    
    # Common service ports
    COMMON_PORTS = {
        21: "FTP",
        22: "SSH",
        23: "Telnet",
        25: "SMTP",
        53: "DNS",
        80: "HTTP",
        110: "POP3",
        143: "IMAP",
        443: "HTTPS",
        445: "SMB",
        3306: "MySQL",
        3389: "RDP",
        5432: "PostgreSQL",
        8080: "HTTP-Proxy",
        8443: "HTTPS-Alt"
    }
    
    def __init__(self, timeout: int = 3, max_concurrent: int = 50,
                 rate_limit: int = 100, logger=None):
        """
        Initialize port scanner.
        
        Args:
            timeout: Connection timeout (seconds)
            max_concurrent: Maximum concurrent connections
            rate_limit: Maximum connections per second
            logger: Logger instance
        """
        self.timeout = timeout
        self.max_concurrent = max_concurrent
        self.rate_limit = rate_limit
        self.logger = logger
        self._scan_delay = 1.0 / rate_limit
    
    def scan_tcp_ports(self, host: str, ports: List[int]) -> List[Dict]:
        """
        Scan TCP ports on a host.
        
        Args:
            host: Target IP address
            ports: List of ports to scan
        
        Returns:
            List of open ports with details
        """
        open_ports = []
        
        if self.logger:
            self.logger.info(f"Starting TCP port scan on {host}")
        
        with ThreadPoolExecutor(max_workers=self.max_concurrent) as executor:
            future_to_port = {
                executor.submit(self._check_tcp_port, host, port): port
                for port in ports
            }
            
            for future in as_completed(future_to_port):
                port = future_to_port[future]
                try:
                    result = future.result()
                    if result:
                        open_ports.append(result)
                        if self.logger:
                            self.logger.info(f"Open port found: {host}:{port}")
                except Exception as e:
                    if self.logger:
                        self.logger.debug(f"Error scanning port {port}: {e}")
        
        return sorted(open_ports, key=lambda x: x['port_number'])
    
    def _check_tcp_port(self, host: str, port: int) -> Optional[Dict]:
        """
        Check if a TCP port is open.
        
        Args:
            host: Target IP
            port: Port number
        
        Returns:
            Port details if open, None otherwise
        """
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            
            result = sock.connect_ex((host, port))
            
            if result == 0:
                # Port is open
                banner = self._grab_banner(sock, port)
                service = self.COMMON_PORTS.get(port, "Unknown")
                
                sock.close()
                
                return {
                    'port_number': port,
                    'protocol': 'tcp',
                    'state': 'open',
                    'service_name': service,
                    'banner': banner,
                    'discovered_at': datetime.now().isoformat()
                }
            
            sock.close()
        except Exception as e:
            if self.logger:
                self.logger.debug(f"TCP scan error for {host}:{port}: {e}")
        
        return None
    
    def _grab_banner(self, sock: socket.socket, port: int) -> Optional[str]:
        """
        Attempt to grab service banner.
        
        Args:
            sock: Connected socket
            port: Port number
        
        Returns:
            Banner string or None
        """
        try:
            # Send appropriate probe based on port
            probe = self._get_probe_for_port(port)
            
            if probe:
                sock.send(probe)
                time.sleep(0.5)  # Wait for response
            
            # Receive banner
            sock.settimeout(2)
            banner = sock.recv(1024)
            
            if banner:
                # Try to decode
                try:
                    return banner.decode('utf-8', errors='ignore').strip()
                except:
                    return banner.hex()[:100]  # Return hex if not text
        
        except socket.timeout:
            pass
        except Exception as e:
            if self.logger:
                self.logger.debug(f"Banner grab error: {e}")
        
        return None
    
    def _get_probe_for_port(self, port: int) -> Optional[bytes]:
        """
        Get appropriate probe for a port.
        
        Args:
            port: Port number
        
        Returns:
            Probe bytes or None
        """
        probes = {
            21: b"",  # FTP usually sends banner first
            22: b"",  # SSH sends banner first
            25: b"HELO test\r\n",
            80: b"GET / HTTP/1.0\r\n\r\n",
            110: b"",  # POP3 sends banner first
            143: b"",  # IMAP sends banner first
            443: b"\x16\x03\x01\x00\xa5\x01\x00\x00\xa1\x03\x03",  # TLS Client Hello
            3306: b"\x3a\x00\x00\x00\x0a\x35\x2e\x35\x2e\x35\x00",  # MySQL probe
        }
        
        return probes.get(port)
    
    def scan_udp_ports(self, host: str, ports: List[int]) -> List[Dict]:
        """
        Scan UDP ports on a host.
        
        Args:
            host: Target IP address
            ports: List of ports to scan
        
        Returns:
            List of open/filtered ports with details
        """
        open_ports = []
        
        if self.logger:
            self.logger.info(f"Starting UDP port scan on {host}")
        
        for port in ports:
            result = self._check_udp_port(host, port)
            if result:
                open_ports.append(result)
                if self.logger:
                    self.logger.info(f"UDP port found: {host}:{port}")
        
        return open_ports
    
    def _check_udp_port(self, host: str, port: int) -> Optional[Dict]:
        """
        Check if a UDP port is open.
        
        Args:
            host: Target IP
            port: Port number
        
        Returns:
            Port details if open/filtered, None otherwise
        """
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(self.timeout)
            
            # Send UDP probe
            probe = self._get_udp_probe(port)
            sock.sendto(probe, (host, port))
            
            # Try to receive response
            try:
                data, addr = sock.recvfrom(1024)
                sock.close()
                
                return {
                    'port_number': port,
                    'protocol': 'udp',
                    'state': 'open',
                    'service_name': self._get_udp_service_name(port),
                    'banner': data.decode('utf-8', errors='ignore').strip()[:200],
                    'discovered_at': datetime.now().isoformat()
                }
            
            except socket.timeout:
                # No response - could be open|filtered or closed
                # For UDP, we can't reliably distinguish
                pass
            
            sock.close()
        
        except Exception as e:
            if self.logger:
                self.logger.debug(f"UDP scan error for {host}:{port}: {e}")
        
        return None
    
    def _get_udp_probe(self, port: int) -> bytes:
        """
        Get UDP probe for a port.
        
        Args:
            port: Port number
        
        Returns:
            UDP probe bytes
        """
        probes = {
            53: b"\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01",
            123: b"\xe3\x00\x00\x00\x00\x00\x00\x00\x00",  # NTP
            161: b"\x30\x26\x02\x01\x00\x04\x06\x70\x75\x62\x6c\x69\x63\xa0\x19\x02\x04\x00\x00\x00\x00\x02\x01\x00\x02\x01\x00\x30\x0b\x30\x09\x06\x05\x2b\x06\x01\x02\x01\x01\x01\x00\x05\x00",  # SNMP
        }
        
        return probes.get(port, b"\x00")
    
    def _get_udp_service_name(self, port: int) -> str:
        """
        Get service name for UDP port.
        
        Args:
            port: Port number
        
        Returns:
            Service name
        """
        services = {
            53: "DNS",
            67: "DHCP",
            68: "DHCP",
            123: "NTP",
            161: "SNMP",
            162: "SNMP-Trap",
            500: "IKE",
            514: "Syslog",
            520: "RIP",
        }
        
        return services.get(port, "Unknown")
    
    def scan_host(self, host: str, tcp_ports: List[int] = None,
                 udp_ports: List[int] = None) -> Dict:
        """
        Comprehensive port scan of a host.
        
        Args:
            host: Target IP
            tcp_ports: TCP ports to scan
            udp_ports: UDP ports to scan
        
        Returns:
            Scan results with all open ports
        """
        if tcp_ports is None:
            tcp_ports = [22, 80, 443, 445, 3306, 5432, 8080]
        
        if udp_ports is None:
            udp_ports = [53, 67, 123, 161, 500]
        
        start_time = datetime.now()
        
        # Scan TCP ports
        tcp_results = self.scan_tcp_ports(host, tcp_ports)
        
        # Scan UDP ports
        udp_results = self.scan_udp_ports(host, udp_ports)
        
        end_time = datetime.now()
        duration = (end_time - start_time).total_seconds()
        
        return {
            'host': host,
            'scan_time': start_time.isoformat(),
            'duration': duration,
            'tcp_ports': tcp_results,
            'udp_ports': udp_results,
            'total_open': len(tcp_results) + len(udp_results)
        }
    
    def get_common_ports(self) -> List[int]:
        """
        Get list of common ports to scan.
        
        Returns:
            List of common port numbers
        """
        return list(self.COMMON_PORTS.keys())
