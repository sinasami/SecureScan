"""
SecureScan Attack Surface Analyzer Module

Categorizes services and analyzes attack surface exposure.
"""

from typing import Dict, List, Optional
from datetime import datetime


class AttackSurfaceAnalyzer:
    """
    Analyzes attack surface by categorizing exposed services.
    """
    
    # Service categories
    CATEGORIES = {
        'web': {
            'name': 'Web Services',
            'ports': [80, 443, 8080, 8443, 8000, 9000, 3000, 5000],
            'services': ['HTTP', 'HTTPS', 'Apache', 'nginx', 'Tomcat', 'Node.js', 'Flask', 'Django'],
            'risk_weight': 1.2
        },
        'remote_admin': {
            'name': 'Remote Administration',
            'ports': [22, 23, 3389, 5900, 5901, 5902, 5800, 10000],
            'services': ['SSH', 'Telnet', 'RDP', 'VNC', 'Webmin'],
            'risk_weight': 1.5
        },
        'database': {
            'name': 'Database Services',
            'ports': [3306, 5432, 1433, 1521, 27017, 27018, 6379, 9200],
            'services': ['MySQL', 'PostgreSQL', 'MSSQL', 'Oracle', 'MongoDB', 'Redis', 'Elasticsearch'],
            'risk_weight': 1.8
        },
        'infrastructure': {
            'name': 'Infrastructure Services',
            'ports': [53, 67, 68, 123, 161, 162, 389, 636, 445, 139, 135],
            'services': ['DNS', 'DHCP', 'NTP', 'SNMP', 'LDAP', 'SMB', 'RPC'],
            'risk_weight': 1.0
        },
        'mail': {
            'name': 'Mail Services',
            'ports': [25, 110, 143, 465, 587, 993, 995],
            'services': ['SMTP', 'POP3', 'IMAP', 'SMTPS', 'IMAPS', 'POP3S'],
            'risk_weight': 1.1
        },
        'file_transfer': {
            'name': 'File Transfer',
            'ports': [20, 21, 69, 2049, 445],
            'services': ['FTP', 'TFTP', 'NFS', 'SMB'],
            'risk_weight': 1.3
        }
    }
    
    def __init__(self, logger=None):
        """
        Initialize attack surface analyzer.
        
        Args:
            logger: Logger instance
        """
        self.logger = logger
    
    def analyze_host(self, host: str, ports: List[Dict]) -> Dict:
        """
        Analyze attack surface for a host.
        
        Args:
            host: Target IP
            ports: List of open ports with service info
        
        Returns:
            Attack surface analysis
        """
        if self.logger:
            self.logger.info(f"Analyzing attack surface for {host}")
        
        # Categorize services
        categories = self._categorize_services(ports)
        
        # Calculate risk scores
        risk_score = self._calculate_risk_score(categories)
        
        # Generate attack surface summary
        summary = self._generate_summary(host, categories, risk_score)
        
        return {
            'host': host,
            'categories': categories,
            'risk_score': risk_score,
            'summary': summary,
            'analyzed_at': datetime.now().isoformat()
        }
    
    def _categorize_services(self, ports: List[Dict]) -> Dict:
        """
        Categorize services by type.
        
        Args:
            ports: List of open ports
        
        Returns:
            Categorized services
        """
        categories = {key: [] for key in self.CATEGORIES}
        categories['other'] = []
        
        for port in ports:
            port_num = port.get('port_number')
            service = port.get('service_name', 'Unknown')
            
            categorized = False
            
            # Check each category
            for cat_key, cat_info in self.CATEGORIES.items():
                # Check by port number
                if port_num in cat_info['ports']:
                    categories[cat_key].append(port)
                    categorized = True
                    break
                
                # Check by service name
                for svc in cat_info['services']:
                    if svc.lower() in service.lower():
                        categories[cat_key].append(port)
                        categorized = True
                        break
                
                if categorized:
                    break
            
            if not categorized:
                categories['other'].append(port)
        
        return categories
    
    def _calculate_risk_score(self, categories: Dict) -> float:
        """
        Calculate overall risk score.
        
        Args:
            categories: Categorized services
        
        Returns:
            Risk score (0-100)
        """
        total_score = 0
        total_weight = 0
        
        for cat_key, cat_info in self.CATEGORIES.items():
            services = categories.get(cat_key, [])
            if services:
                weight = cat_info['risk_weight']
                count = len(services)
                
                # Higher count = higher risk
                count_factor = min(count * 5, 25)  # Cap at 25
                
                # Check for high-risk services
                high_risk = self._check_high_risk_services(services)
                
                category_score = (count_factor + high_risk) * weight
                total_score += category_score
                total_weight += weight
        
        if total_weight == 0:
            return 0
        
        # Normalize to 0-100
        normalized_score = (total_score / total_weight) * 4
        return min(normalized_score, 100)
    
    def _check_high_risk_services(self, services: List[Dict]) -> int:
        """
        Check for high-risk services.
        
        Args:
            services: List of services
        
        Returns:
            Risk bonus points
        """
        high_risk_services = [
            'Telnet', 'FTP', 'SMB', 'RDP', 'VNC',
            'MySQL', 'PostgreSQL', 'MSSQL', 'MongoDB'
        ]
        
        bonus = 0
        for svc in services:
            service_name = svc.get('service_name', '')
            for high_risk in high_risk_services:
                if high_risk.lower() in service_name.lower():
                    bonus += 10
                    break
        
        return min(bonus, 30)  # Cap at 30
    
    def _generate_summary(self, host: str, categories: Dict, risk_score: float) -> Dict:
        """
        Generate attack surface summary.
        
        Args:
            host: Target IP
            categories: Categorized services
            risk_score: Overall risk score
        
        Returns:
            Summary dictionary
        """
        total_services = sum(len(services) for services in categories.values())
        
        # Determine risk level
        if risk_score >= 70:
            risk_level = 'HIGH'
        elif risk_score >= 40:
            risk_level = 'MEDIUM'
        else:
            risk_level = 'LOW'
        
        # Count services per category
        category_counts = {
            cat_key: len(services)
            for cat_key, services in categories.items()
        }
        
        # Identify primary attack vectors
        primary_vectors = self._identify_attack_vectors(categories)
        
        return {
            'host': host,
            'total_exposed_services': total_services,
            'risk_score': round(risk_score, 2),
            'risk_level': risk_level,
            'category_breakdown': category_counts,
            'primary_attack_vectors': primary_vectors,
            'recommendations': self._generate_recommendations(categories, risk_score)
        }
    
    def _identify_attack_vectors(self, categories: Dict) -> List[str]:
        """
        Identify primary attack vectors.
        
        Args:
            categories: Categorized services
        
        Returns:
            List of attack vectors
        """
        vectors = []
        
        # Check each category
        if categories.get('web'):
            vectors.append('Web Application Attacks')
        
        if categories.get('remote_admin'):
            vectors.append('Remote Access Exploitation')
        
        if categories.get('database'):
            vectors.append('Database Breach/Data Theft')
        
        if categories.get('infrastructure'):
            vectors.append('Infrastructure Compromise')
        
        if categories.get('mail'):
            vectors.append('Email-based Attacks')
        
        if categories.get('file_transfer'):
            vectors.append('File Transfer Abuse')
        
        return vectors
    
    def _generate_recommendations(self, categories: Dict, risk_score: float) -> List[str]:
        """
        Generate security recommendations.
        
        Args:
            categories: Categorized services
            risk_score: Overall risk score
        
        Returns:
            List of recommendations
        """
        recommendations = []
        
        # High-level recommendations
        if risk_score >= 70:
            recommendations.append(
                "CRITICAL: Immediate security review required. High attack surface exposure detected."
            )
        elif risk_score >= 40:
            recommendations.append(
                "MEDIUM: Security improvements recommended. Review exposed services."
            )
        
        # Category-specific recommendations
        if categories.get('remote_admin'):
            recommendations.append(
                "Review remote administration services. Consider VPN access instead of direct exposure."
            )
        
        if categories.get('database'):
            recommendations.append(
                "Database services exposed to network. Implement network segmentation and access controls."
            )
        
        if categories.get('web'):
            recommendations.append(
                "Web services detected. Ensure WAF protection and regular security testing."
            )
        
        # Check for outdated protocols
        for cat_services in categories.values():
            for svc in cat_services:
                service_name = svc.get('service_name', '')
                if 'telnet' in service_name.lower():
                    recommendations.append(
                        "URGENT: Telnet detected. Replace with SSH immediately."
                    )
                if 'ftp' in service_name.lower():
                    recommendations.append(
                        "FTP service detected. Consider SFTP or FTPS for secure file transfer."
                    )
        
        return recommendations
    
    def analyze_network(self, hosts: List[Dict]) -> Dict:
        """
        Analyze attack surface for entire network.
        
        Args:
            hosts: List of hosts with their services
        
        Returns:
            Network-wide attack surface analysis
        """
        all_categories = {key: [] for key in self.CATEGORIES}
        all_categories['other'] = []
        
        host_analyses = []
        total_risk = 0
        
        for host in hosts:
            ip = host.get('ip_address')
            ports = host.get('ports', [])
            
            analysis = self.analyze_host(ip, ports)
            host_analyses.append(analysis)
            
            # Aggregate categories
            for cat_key, services in analysis['categories'].items():
                all_categories[cat_key].extend(services)
            
            total_risk += analysis['risk_score']
        
        avg_risk = total_risk / len(hosts) if hosts else 0
        
        return {
            'network_summary': {
                'total_hosts': len(hosts),
                'average_risk_score': round(avg_risk, 2),
                'total_exposed_services': sum(len(s) for s in all_categories.values())
            },
            'aggregate_categories': all_categories,
            'host_analyses': host_analyses,
            'analyzed_at': datetime.now().isoformat()
        }
