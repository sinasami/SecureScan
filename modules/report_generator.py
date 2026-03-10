"""
SecureScan Report Generator Module

Generates professional PDF and HTML reports with visualizations.
"""

import json
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional


class ReportGenerator:
    """
    Generate professional security assessment reports.
    """
    
    def __init__(self, company_name: str = "SecureScan Security Assessment",
                 output_dir: str = "reports", logger=None):
        """
        Initialize report generator.
        
        Args:
            company_name: Company name for reports
            output_dir: Output directory for reports
            logger: Logger instance
        """
        self.company_name = company_name
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(exist_ok=True)
        self.logger = logger
    
    def generate_html_report(self, scan_data: Dict, filename: Optional[str] = None) -> str:
        """
        Generate HTML report.
        
        Args:
            scan_data: Scan results data
            filename: Output filename
        
        Returns:
            Path to generated report
        """
        if not filename:
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            filename = f"securescan_report_{timestamp}.html"
        
        output_path = self.output_dir / filename
        
        html_content = self._build_html_report(scan_data)
        
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(html_content)
        
        if self.logger:
            self.logger.info(f"HTML report generated: {output_path}")
        
        return str(output_path)
    
    def generate_json_report(self, scan_data: Dict, filename: Optional[str] = None) -> str:
        """
        Generate JSON report.
        
        Args:
            scan_data: Scan results data
            filename: Output filename
        
        Returns:
            Path to generated report
        """
        if not filename:
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            filename = f"securescan_report_{timestamp}.json"
        
        output_path = self.output_dir / filename
        
        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(scan_data, f, indent=2, default=str)
        
        if self.logger:
            self.logger.info(f"JSON report generated: {output_path}")
        
        return str(output_path)
    
    def _build_html_report(self, data: Dict) -> str:
        """
        Build HTML report content.
        
        Args:
            data: Scan data
        
        Returns:
            HTML content
        """
        scan = data.get('scan', {})
        hosts = data.get('hosts', [])
        vulns = data.get('vulnerabilities', [])
        stats = data.get('vulnerability_stats', {})
        
        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>SecureScan Security Assessment Report</title>
    <style>
        * {{
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }}
        
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            line-height: 1.6;
            color: #333;
            background: #f5f5f5;
        }}
        
        .container {{
            max-width: 1200px;
            margin: 0 auto;
            padding: 20px;
        }}
        
        .header {{
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 40px;
            border-radius: 10px;
            margin-bottom: 30px;
            box-shadow: 0 4px 6px rgba(0,0,0,0.1);
        }}
        
        .header h1 {{
            font-size: 2.5em;
            margin-bottom: 10px;
        }}
        
        .header p {{
            opacity: 0.9;
            font-size: 1.1em;
        }}
        
        .summary-cards {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }}
        
        .card {{
            background: white;
            padding: 25px;
            border-radius: 10px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
            border-left: 4px solid #667eea;
        }}
        
        .card h3 {{
            color: #667eea;
            margin-bottom: 10px;
            font-size: 0.9em;
            text-transform: uppercase;
        }}
        
        .card .value {{
            font-size: 2em;
            font-weight: bold;
            color: #333;
        }}
        
        .section {{
            background: white;
            padding: 30px;
            border-radius: 10px;
            margin-bottom: 30px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }}
        
        .section h2 {{
            color: #333;
            margin-bottom: 20px;
            padding-bottom: 10px;
            border-bottom: 2px solid #667eea;
        }}
        
        table {{
            width: 100%;
            border-collapse: collapse;
            margin-top: 15px;
        }}
        
        th, td {{
            padding: 12px;
            text-align: left;
            border-bottom: 1px solid #ddd;
        }}
        
        th {{
            background: #f8f9fa;
            font-weight: 600;
            color: #555;
        }}
        
        tr:hover {{
            background: #f8f9fa;
        }}
        
        .severity {{
            display: inline-block;
            padding: 4px 12px;
            border-radius: 20px;
            font-size: 0.85em;
            font-weight: 600;
        }}
        
        .severity-critical {{
            background: #fee;
            color: #c33;
        }}
        
        .severity-high {{
            background: #ffe8e8;
            color: #d9534f;
        }}
        
        .severity-medium {{
            background: #fff3cd;
            color: #856404;
        }}
        
        .severity-low {{
            background: #d4edda;
            color: #155724;
        }}
        
        .vulnerability {{
            background: #f8f9fa;
            padding: 20px;
            border-radius: 8px;
            margin-bottom: 15px;
            border-left: 4px solid #dc3545;
        }}
        
        .vulnerability h4 {{
            color: #333;
            margin-bottom: 10px;
        }}
        
        .vulnerability p {{
            color: #666;
            margin-bottom: 8px;
        }}
        
        .footer {{
            text-align: center;
            padding: 20px;
            color: #666;
            font-size: 0.9em;
        }}
        
        .risk-meter {{
            height: 30px;
            background: linear-gradient(to right, #28a745, #ffc107, #dc3545);
            border-radius: 15px;
            position: relative;
            margin: 20px 0;
        }}
        
        .risk-indicator {{
            position: absolute;
            top: -5px;
            width: 4px;
            height: 40px;
            background: #333;
            border-radius: 2px;
        }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🔒 SecureScan Security Assessment</h1>
            <p>{self.company_name}</p>
            <p>Report Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
        </div>
        
        <div class="summary-cards">
            <div class="card">
                <h3>Total Hosts</h3>
                <div class="value">{scan.get('total_hosts', 0)}</div>
            </div>
            <div class="card">
                <h3>Vulnerabilities</h3>
                <div class="value">{scan.get('total_vulnerabilities', 0)}</div>
            </div>
            <div class="card">
                <h3>Critical Issues</h3>
                <div class="value" style="color: #dc3545;">{stats.get('CRITICAL', 0)}</div>
            </div>
            <div class="card">
                <h3>High Risk</h3>
                <div class="value" style="color: #fd7e14;">{stats.get('HIGH', 0)}</div>
            </div>
        </div>
        
        <div class="section">
            <h2>📊 Executive Summary</h2>
            <p><strong>Scan Name:</strong> {scan.get('scan_name', 'N/A')}</p>
            <p><strong>Target:</strong> {scan.get('target', 'N/A')}</p>
            <p><strong>Scan Date:</strong> {scan.get('start_time', 'N/A')}</p>
            <p><strong>Duration:</strong> {scan.get('duration', 0):.2f} seconds</p>
            <br>
            <p>This security assessment identified <strong>{scan.get('total_vulnerabilities', 0)} vulnerabilities</strong> across 
            <strong>{scan.get('total_hosts', 0)} hosts</strong>. Immediate attention is required for 
            <strong>{stats.get('CRITICAL', 0)} critical</strong> and <strong>{stats.get('HIGH', 0)} high-risk</strong> issues.</p>
        </div>
        
        <div class="section">
            <h2>🖥️ Discovered Hosts</h2>
            <table>
                <thead>
                    <tr>
                        <th>IP Address</th>
                        <th>Hostname</th>
                        <th>Status</th>
                        <th>Open Ports</th>
                    </tr>
                </thead>
                <tbody>
"""
        
        # Add host rows
        for host in hosts:
            ports = host.get('ports', [])
            port_count = len(ports)
            html += f"""
                    <tr>
                        <td>{host.get('ip_address', 'N/A')}</td>
                        <td>{host.get('hostname', 'N/A')}</td>
                        <td>{host.get('status', 'N/A')}</td>
                        <td>{port_count}</td>
                    </tr>
"""
        
        html += """
                </tbody>
            </table>
        </div>
        
        <div class="section">
            <h2>⚠️ Vulnerability Findings</h2>
"""
        
        # Add vulnerabilities
        for vuln in vulns[:20]:  # Limit to 20 for HTML
            severity = vuln.get('severity', 'UNKNOWN')
            html += f"""
            <div class="vulnerability">
                <h4>{vuln.get('cve_id', 'N/A')} - {vuln.get('title', 'Unknown')}</h4>
                <p><strong>Host:</strong> {vuln.get('host', 'N/A')}:{vuln.get('port', 'N/A')}</p>
                <p><strong>Service:</strong> {vuln.get('service', 'N/A')}</p>
                <p><strong>Severity:</strong> <span class="severity severity-{severity.lower()}">{severity}</span></p>
                <p><strong>CVSS Score:</strong> {vuln.get('cvss_score', 'N/A')}</p>
                <p><strong>Description:</strong> {vuln.get('description', 'N/A')[:200]}...</p>
            </div>
"""
        
        html += """
        </div>
        
        <div class="section">
            <h2>📋 Recommendations</h2>
            <ol>
                <li><strong>Immediate Action Required:</strong> Address all Critical and High severity vulnerabilities within 24-48 hours.</li>
                <li><strong>Patch Management:</strong> Implement regular patch management for all identified vulnerable services.</li>
                <li><strong>Network Segmentation:</strong> Consider network segmentation to limit exposure of critical services.</li>
                <li><strong>Monitoring:</strong> Deploy continuous monitoring for the identified attack vectors.</li>
                <li><strong>Re-scan:</strong> Schedule follow-up scans to verify remediation efforts.</li>
            </ol>
        </div>
        
        <div class="footer">
            <p>Generated by SecureScan - Network Security Assessment Platform</p>
            <p>© 2025 SecureScan. For authorized security testing only.</p>
        </div>
    </div>
</body>
</html>
"""
        
        return html
    
    def generate_summary_text(self, scan_data: Dict) -> str:
        """
        Generate plain text summary.
        
        Args:
            scan_data: Scan data
        
        Returns:
            Text summary
        """
        scan = scan_data.get('scan', {})
        stats = scan_data.get('vulnerability_stats', {})
        
        summary = f"""
SECURESCAN SECURITY ASSESSMENT SUMMARY
{'=' * 50}

Scan Information:
- Name: {scan.get('scan_name', 'N/A')}
- Target: {scan.get('target', 'N/A')}
- Date: {scan.get('start_time', 'N/A')}
- Duration: {scan.get('duration', 0):.2f} seconds

Results Summary:
- Total Hosts: {scan.get('total_hosts', 0)}
- Total Vulnerabilities: {scan.get('total_vulnerabilities', 0)}
- Critical: {stats.get('CRITICAL', 0)}
- High: {stats.get('HIGH', 0)}
- Medium: {stats.get('MEDIUM', 0)}
- Low: {stats.get('LOW', 0)}

Risk Level: {'HIGH' if stats.get('CRITICAL', 0) > 0 else 'MEDIUM' if stats.get('HIGH', 0) > 0 else 'LOW'}

Recommendation: {'Immediate action required' if stats.get('CRITICAL', 0) > 0 else 'Address high-risk issues promptly'}

Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
"""
        return summary
