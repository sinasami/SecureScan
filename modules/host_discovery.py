"""
SecureScan Host Discovery Module

Discovers live hosts on the network using various techniques.
"""

import subprocess
import platform
import socket
from typing import List, Dict, Optional
from datetime import datetime
import ipaddress
import subprocess


class HostDiscovery:
    """
    Host discovery using ping sweep, ARP scan, and other techniques.
    """
    
    def __init__(self, timeout: int = 2, retries: int = 1, logger=None):
        """
        Initialize host discovery.
        
        Args:
            timeout: Timeout for each host check (seconds)
            retries: Number of retry attempts
            logger: Logger instance
        """
        self.timeout = timeout
        self.retries = retries
        self.logger = logger
    
    def discover_hosts(self, targets: List[str]) -> List[Dict]:
        """
        Discover live hosts from target list.
        
        Args:
            targets: List of IP addresses or network ranges (CIDR)
        
        Returns:
            List of discovered hosts with details
        """
        live_hosts = []
        
        for target in targets:
            try:
                # Check if it's a network range
                if '/' in target:
                    hosts = self._scan_network_range(target)
                    live_hosts.extend(hosts)
                else:
                    # Single host
                    host = self._check_host(target)
                    if host:
                        live_hosts.append(host)
            except Exception as e:
                if self.logger:
                    self.logger.error(f"Error scanning target {target}: {e}")
        
        return live_hosts
    
    def _check_host(self, ip: str) -> Optional[Dict]:
        """
        Check if a single host is alive using ping.
        
        Args:
            ip: IP address to check
        
        Returns:
            Host dict if alive, None otherwise
        """
        for attempt in range(self.retries + 1):
            try:
                # Determine ping command based on OS
                if platform.system().lower() == "windows":
                    cmd = ["ping", "-n", "1", "-w", str(self.timeout * 1000), ip]
                else:
                    cmd = ["ping", "-c", "1", "-W", str(self.timeout), ip]
                
                result = subprocess.run(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    timeout=self.timeout + 2
                )
                
                if result.returncode == 0:
                    # Host is alive
                    response_time = self._parse_ping_time(result.stdout.decode())
                    hostname = self._get_hostname(ip)
                    
                    return {
                        'ip_address': ip,
                        'hostname': hostname,
                        'status': 'up',
                        'response_time': response_time,
                        'discovered_at': datetime.now().isoformat()
                    }
                
            except subprocess.TimeoutExpired:
                if self.logger:
                    self.logger.debug(f"Ping timeout for {ip}")
            except Exception as e:
                if self.logger:
                    self.logger.debug(f"Ping error for {ip}: {e}")
        
        return None
    
    def _scan_network_range(self, network: str) -> List[Dict]:
        """
        Scan a network range using ping sweep.
        
        Args:
            network: Network range in CIDR notation (e.g., "192.168.1.0/24")
        
        Returns:
            List of discovered hosts
        """
        live_hosts = []
        
        try:
            net = ipaddress.ip_network(network, strict=False)
            
            # Limit scan to reasonable size
            if net.num_addresses > 256:
                if self.logger:
                    self.logger.warning(f"Network {network} is large ({net.num_addresses} addresses). Scanning first 256.")
                hosts = list(net.hosts())[:256]
            else:
                hosts = list(net.hosts())
            
            for ip in hosts:
                host = self._check_host(str(ip))
                if host:
                    live_hosts.append(host)
                    if self.logger:
                        self.logger.info(f"Discovered host: {host['ip_address']}")
        
        except ValueError as e:
            if self.logger:
                self.logger.error(f"Invalid network range {network}: {e}")
        
        return live_hosts
    
    def _parse_ping_time(self, output: str) -> Optional[float]:
        """
        Parse ping response time from output.
        
        Args:
            output: Ping command output
        
        Returns:
            Response time in milliseconds or None
        """
        try:
            # Linux/Mac: time=0.123 ms
            # Windows: time=123ms
            if "time=" in output:
                parts = output.split("time=")
                if len(parts) > 1:
                    time_part = parts[1].split()[0]
                    return float(time_part.replace("ms", ""))
        except:
            pass
        return None
    
    def _get_hostname(self, ip: str) -> Optional[str]:
        """
        Try to resolve hostname from IP.
        
        Args:
            ip: IP address
        
        Returns:
            Hostname or None
        """
        try:
            hostname, _, _ = socket.gethostbyaddr(ip)
            return hostname
        except:
            return None
    
    def arp_scan(self, interface: Optional[str] = None) -> List[Dict]:
        """
        Perform ARP scan to discover hosts on local network.
        
        Args:
            interface: Network interface to use
        
        Returns:
            List of discovered hosts with MAC addresses
        """
        discovered = []
        
        try:
            # Try using arp command
            if platform.system().lower() == "windows":
                cmd = ["arp", "-a"]
            else:
                cmd = ["ip", "neigh", "show"]
            
            result = subprocess.run(cmd, capture_output=True, text=True)
            
            if result.returncode == 0:
                discovered = self._parse_arp_output(result.stdout)
        
        except Exception as e:
            if self.logger:
                self.logger.error(f"ARP scan failed: {e}")
        
        return discovered
    
    def _parse_arp_output(self, output: str) -> List[Dict]:
        """
        Parse ARP command output.
        
        Args:
            output: ARP command output
        
        Returns:
            List of hosts with MAC addresses
        """
        hosts = []
        
        for line in output.split('\n'):
            # Parse different ARP output formats
            parts = line.split()
            if len(parts) >= 2:
                ip = None
                mac = None
                
                for part in parts:
                    # Look for IP address
                    if '.' in part and not ip:
                        try:
                            ipaddress.ip_address(part.strip('()'))
                            ip = part.strip('()')
                        except:
                            pass
                    
                    # Look for MAC address
                    if ':' in part and len(part) == 17:
                        mac = part
                
                if ip and mac:
                    hosts.append({
                        'ip_address': ip,
                        'mac_address': mac,
                        'status': 'up',
                        'discovered_at': datetime.now().isoformat()
                    })
        
        return hosts
    
    def tcp_syn_scan(self, ip: str, ports: List[int] = [80, 443, 22, 445]) -> bool:
        """
        Quick TCP SYN scan to check if host is alive.
        
        Args:
            ip: Target IP
            ports: Common ports to check
        
        Returns:
            True if any port responds
        """
        for port in ports:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(self.timeout)
                result = sock.connect_ex((ip, port))
                sock.close()
                
                if result == 0:
                    return True
            except:
                pass
        
        return False
