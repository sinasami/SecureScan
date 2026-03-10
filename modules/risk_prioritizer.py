"""
SecureScan Risk Prioritizer Module

Prioritizes vulnerabilities based on multiple risk factors.
"""

from typing import Dict, List, Optional
from datetime import datetime


class RiskPrioritizer:
    """
    Risk prioritization using multiple factors.
    """
    
    # Risk weights
    WEIGHTS = {
        'cvss_score': 0.35,
        'exploit_availability': 0.25,
        'service_criticality': 0.20,
        'exposure': 0.15,
        'asset_value': 0.05
    }
    
    # Service criticality scores
    SERVICE_CRITICALITY = {
        'Database': 10,
        'SSH': 9,
        'RDP': 9,
        'SMB': 8,
        'HTTP': 7,
        'HTTPS': 7,
        'DNS': 6,
        'SMTP': 6,
        'SNMP': 5,
        'NTP': 3,
        'FTP': 8,
        'Telnet': 10  # Critical - outdated protocol
    }
    
    def __init__(self, logger=None):
        """
        Initialize risk prioritizer.
        
        Args:
            logger: Logger instance
        """
        self.logger = logger
    
    def prioritize_vulnerabilities(self, vulnerabilities: List[Dict],
                                   hosts: List[Dict]) -> List[Dict]:
        """
        Prioritize vulnerabilities based on risk factors.
        
        Args:
            vulnerabilities: List of vulnerabilities
            hosts: List of hosts with context
        
        Returns:
            Prioritized vulnerabilities with risk scores
        """
        if self.logger:
            self.logger.info(f"Prioritizing {len(vulnerabilities)} vulnerabilities")
        
        prioritized = []
        
        for vuln in vulnerabilities:
            # Calculate risk score
            risk_score = self._calculate_risk_score(vuln, hosts)
            
            # Add prioritization data
            vuln['risk_score'] = risk_score
            vuln['priority'] = self._get_priority_level(risk_score)
            vuln['remediation_urgency'] = self._get_urgency(risk_score)
            
            prioritized.append(vuln)
        
        # Sort by risk score (descending)
        prioritized.sort(key=lambda x: x['risk_score'], reverse=True)
        
        return prioritized
    
    def _calculate_risk_score(self, vuln: Dict, hosts: List[Dict]) -> float:
        """
        Calculate comprehensive risk score.
        
        Args:
            vuln: Vulnerability data
            hosts: Host context
        
        Returns:
            Risk score (0-100)
        """
        scores = {}
        
        # CVSS Score (0-10 normalized to 0-100)
        cvss = vuln.get('cvss_score', 0)
        scores['cvss_score'] = min(cvss * 10, 100)
        
        # Exploit availability
        exploit_available = vuln.get('exploit_available', False)
        exploit_maturity = vuln.get('exploit_maturity', 'Unproven')
        
        if exploit_available:
            if exploit_maturity == 'Functional':
                scores['exploit_availability'] = 100
            else:
                scores['exploit_availability'] = 75
        else:
            scores['exploit_availability'] = 25
        
        # Service criticality
        service = vuln.get('service', 'Unknown')
        scores['service_criticality'] = self._get_service_criticality(service)
        
        # Exposure (internet-facing vs internal)
        host = vuln.get('host', '')
        scores['exposure'] = self._get_exposure_score(host, hosts)
        
        # Asset value (default to medium)
        scores['asset_value'] = 50
        
        # Calculate weighted score
        total_score = 0
        for factor, weight in self.WEIGHTS.items():
            total_score += scores.get(factor, 0) * weight
        
        return round(total_score, 2)
    
    def _get_service_criticality(self, service: str) -> float:
        """
        Get criticality score for a service.
        
        Args:
            service: Service name
        
        Returns:
            Criticality score (0-100)
        """
        for svc_name, score in self.SERVICE_CRITICALITY.items():
            if svc_name.lower() in service.lower():
                return score * 10
        
        return 50  # Default medium
    
    def _get_exposure_score(self, host: str, hosts: List[Dict]) -> float:
        """
        Get exposure score for a host.
        
        Args:
            host: Host IP
            hosts: List of hosts
        
        Returns:
            Exposure score (0-100)
        """
        # Check if host is internet-facing
        private_ranges = [
            '10.',
            '172.16.', '172.17.', '172.18.', '172.19.', '172.20.',
            '172.21.', '172.22.', '172.23.', '172.24.', '172.25.',
            '172.26.', '172.27.', '172.28.', '172.29.', '172.30.', '172.31.',
            '192.168.',
            '127.',
            '169.254.'
        ]
        
        is_private = any(host.startswith(prefix) for prefix in private_ranges)
        
        if is_private:
            return 60  # Internal exposure
        else:
            return 100  # Internet-facing
    
    def _get_priority_level(self, risk_score: float) -> str:
        """
        Get priority level from risk score.
        
        Args:
            risk_score: Risk score
        
        Returns:
            Priority level
        """
        if risk_score >= 80:
            return 'CRITICAL'
        elif risk_score >= 60:
            return 'HIGH'
        elif risk_score >= 40:
            return 'MEDIUM'
        elif risk_score >= 20:
            return 'LOW'
        else:
            return 'INFO'
    
    def _get_urgency(self, risk_score: float) -> str:
        """
        Get remediation urgency.
        
        Args:
            risk_score: Risk score
        
        Returns:
            Urgency description
        """
        if risk_score >= 80:
            return 'Immediate - Within 24 hours'
        elif risk_score >= 60:
            return 'High - Within 7 days'
        elif risk_score >= 40:
            return 'Medium - Within 30 days'
        elif risk_score >= 20:
            return 'Low - Within 90 days'
        else:
            return 'Informational - As resources permit'
    
    def generate_remediation_plan(self, prioritized_vulns: List[Dict]) -> Dict:
        """
        Generate remediation plan.
        
        Args:
            prioritized_vulns: Prioritized vulnerabilities
        
        Returns:
            Remediation plan
        """
        plan = {
            'summary': {
                'total_vulnerabilities': len(prioritized_vulns),
                'critical': len([v for v in prioritized_vulns if v['priority'] == 'CRITICAL']),
                'high': len([v for v in prioritized_vulns if v['priority'] == 'HIGH']),
                'medium': len([v for v in prioritized_vulns if v['priority'] == 'MEDIUM']),
                'low': len([v for v in prioritized_vulns if v['priority'] == 'LOW']),
            },
            'phases': []
        }
        
        # Phase 1: Critical (0-24 hours)
        critical = [v for v in prioritized_vulns if v['priority'] == 'CRITICAL']
        if critical:
            plan['phases'].append({
                'phase': 1,
                'timeframe': '0-24 hours',
                'priority': 'CRITICAL',
                'vulnerabilities': critical,
                'actions': self._generate_phase_actions(critical)
            })
        
        # Phase 2: High (1-7 days)
        high = [v for v in prioritized_vulns if v['priority'] == 'HIGH']
        if high:
            plan['phases'].append({
                'phase': 2,
                'timeframe': '1-7 days',
                'priority': 'HIGH',
                'vulnerabilities': high,
                'actions': self._generate_phase_actions(high)
            })
        
        # Phase 3: Medium (8-30 days)
        medium = [v for v in prioritized_vulns if v['priority'] == 'MEDIUM']
        if medium:
            plan['phases'].append({
                'phase': 3,
                'timeframe': '8-30 days',
                'priority': 'MEDIUM',
                'vulnerabilities': medium,
                'actions': self._generate_phase_actions(medium)
            })
        
        # Phase 4: Low (31-90 days)
        low = [v for v in prioritized_vulns if v['priority'] == 'LOW']
        if low:
            plan['phases'].append({
                'phase': 4,
                'timeframe': '31-90 days',
                'priority': 'LOW',
                'vulnerabilities': low,
                'actions': self._generate_phase_actions(low)
            })
        
        return plan
    
    def _generate_phase_actions(self, vulnerabilities: List[Dict]) -> List[str]:
        """
        Generate recommended actions for a phase.
        
        Args:
            vulnerabilities: Vulnerabilities in phase
        
        Returns:
            List of actions
        """
        actions = []
        
        # Group by service
        services = {}
        for vuln in vulnerabilities:
            service = vuln.get('service', 'Unknown')
            if service not in services:
                services[service] = []
            services[service].append(vuln)
        
        # Generate actions per service
        for service, vulns in services.items():
            cves = [v.get('cve_id') for v in vulns if v.get('cve_id')]
            
            if cves:
                actions.append(
                    f"Update {service} to latest version to address: {', '.join(cves[:3])}"
                )
            
            # Check for configuration issues
            if any('Telnet' in str(v.get('service', '')) for v in vulns):
                actions.append(f"Disable Telnet on affected hosts. Use SSH instead.")
            
            if any('FTP' in str(v.get('service', '')) for v in vulns):
                actions.append(f"Replace FTP with SFTP or FTPS for secure file transfer.")
        
        return actions
    
    def get_risk_trend(self, current_scan: Dict, previous_scan: Optional[Dict]) -> Dict:
        """
        Compare risk trends between scans.
        
        Args:
            current_scan: Current scan results
            previous_scan: Previous scan results
        
        Returns:
            Risk trend analysis
        """
        if not previous_scan:
            return {
                'trend': 'NEW',
                'change': 'N/A',
                'message': 'First scan - no trend data available'
            }
        
        current_score = current_scan.get('average_risk_score', 0)
        previous_score = previous_scan.get('average_risk_score', 0)
        
        change = current_score - previous_score
        
        if change > 10:
            trend = 'WORSENING'
            message = f"Risk score increased by {change:.1f} points"
        elif change < -10:
            trend = 'IMPROVING'
            message = f"Risk score decreased by {abs(change):.1f} points"
        else:
            trend = 'STABLE'
            message = f"Risk score stable (change: {change:.1f} points)"
        
        return {
            'trend': trend,
            'change': round(change, 2),
            'current_score': current_score,
            'previous_score': previous_score,
            'message': message
        }
