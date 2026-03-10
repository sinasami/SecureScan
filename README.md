# SecureScan - Network Security Assessment Platform

A comprehensive, automated Network Security Assessment and Vulnerability Analysis Platform built in Python. Designed for authorized security testing and vulnerability assessment.

## ⚠️ Legal Notice

**SecureScan is intended for authorized security testing only.** Always obtain explicit written permission before scanning any network or system you do not own. Unauthorized scanning may violate local, state, and federal laws.

## Features

- **Host Discovery**: Ping sweep, ARP scan, and TCP SYN scanning
- **Port Scanning**: TCP and UDP port scanning with configurable rates
- **Service Detection**: Automatic service identification and version detection
- **Vulnerability Analysis**: CVE database integration and risk assessment
- **Attack Surface Analysis**: Categorization of exposed services
- **Risk Prioritization**: CVSS-based risk scoring
- **Professional Reporting**: PDF and HTML report generation
- **Database Storage**: SQLite database for scan results and audit trails
- **Web Dashboard**: FastAPI-based dashboard for visualization
- **Comprehensive Logging**: Full audit trail for compliance

## Project Structure

```
SecureScan/
├── config/
│   └── targets.yaml          # Target configuration
├── modules/
│   ├── __init__.py
│   ├── logger.py             # Logging and audit module
│   ├── database.py           # Database operations
│   ├── host_discovery.py     # Host discovery module
│   ├── port_scanner.py       # Port scanning module
│   ├── service_detector.py   # Service detection module
│   ├── vulnerability_analyzer.py  # CVE analysis module
│   ├── attack_surface_analyzer.py # Attack surface module
│   ├── risk_prioritizer.py   # Risk prioritization module
│   └── report_generator.py   # Report generation module
├── reports/                  # Generated reports
├── db/                       # SQLite database
├── logs/                     # Log files
├── main.py                   # Main orchestration script
├── dashboard.py              # Web dashboard (FastAPI)
├── requirements.txt          # Python dependencies
└── README.md                 # This file
```

## Installation

### Prerequisites

- Python 3.11 or higher
- pip package manager
- Root/Administrator privileges (for some scanning features)

### Install Dependencies

```bash
pip install -r requirements.txt
```

### Create Required Directories

```bash
mkdir -p reports db logs
```

## Usage

### Basic Scan

Scan a single target:

```bash
python main.py --target 192.168.1.1
```

### Network Scan

Scan an entire network range:

```bash
python main.py --network 192.168.1.0/24 --name "Network Assessment"
```

### Export Results

Export results in different formats:

```bash
# JSON format
python main.py --target 192.168.1.1 --export json

# HTML report
python main.py --target 192.168.1.1 --export html
```

### Using Configuration File

Edit `config/targets.yaml` to define targets and scan settings:

```yaml
targets:
  hosts:
    - 192.168.1.1
    - 192.168.1.2
  networks:
    - 192.168.1.0/24
```

Then run:

```bash
python main.py --config config/targets.yaml
```

## Web Dashboard

Start the web dashboard:

```bash
python dashboard.py
```

Access the dashboard at: http://localhost:8080

Default credentials:
- Username: admin
- Password: changeme

**Important:** Change the default password before deploying!

## Configuration

### Scan Settings

Edit `config/targets.yaml` to customize:

- Target hosts and networks
- Port ranges
- Scan rates and timeouts
- Vulnerability analysis settings
- Report formats

### Safe Scanning

The configuration includes safe defaults:

```yaml
scan_config:
  scan_rate: 100        # Packets per second
  timeout: 5            # Connection timeout
  retries: 2            # Retry attempts
  safe_mode: true       # Safe scanning mode
  max_concurrent: 10    # Max concurrent hosts
```

## Modules

### Host Discovery

Discovers live hosts using:
- ICMP ping sweep
- ARP scanning
- TCP SYN probes

### Port Scanner

Scans TCP and UDP ports with:
- Multi-threaded scanning
- Service banner grabbing
- Configurable scan rates
- Common port database

### Service Detector

Identifies services using:
- Banner analysis
- Protocol-specific probes
- SSL/TLS certificate inspection
- Version fingerprinting

### Vulnerability Analyzer

Analyzes vulnerabilities by:
- Querying CVE/NVD database
- Checking known vulnerable versions
- CVSS scoring
- Exploit availability checking

### Report Generator

Generates professional reports with:
- Executive summary
- Host and port inventory
- Vulnerability findings
- Risk prioritization
- Remediation recommendations
- Visual attack surface

## Database Schema

The SQLite database stores:

- **scans**: Scan metadata and statistics
- **hosts**: Discovered hosts
- **ports**: Open ports and banners
- **vulnerabilities**: CVE findings
- **attack_surface**: Attack surface analysis
- **audit_log**: Audit trail for compliance

## API Reference

### SecureScan Class

```python
from main import SecureScan

# Initialize scanner
scanner = SecureScan(config_path='config/targets.yaml')

# Run scan
scan_id = scanner.run_scan(
    targets=['192.168.1.1', '192.168.1.0/24'],
    scan_name='My Scan'
)

# Export results
scanner.export_results(scan_id, format='html')
```

### Individual Modules

```python
from modules.host_discovery import HostDiscovery
from modules.port_scanner import PortScanner

# Host discovery
discovery = HostDiscovery()
hosts = discovery.discover_hosts(['192.168.1.0/24'])

# Port scanning
scanner = PortScanner()
results = scanner.scan_tcp_ports('192.168.1.1', [22, 80, 443])
```

## Security Considerations

### Safe Defaults

- Rate limiting enabled by default
- Conservative timeout values
- Limited concurrent connections
- Safe scan mode

### Best Practices

1. Always obtain written authorization
2. Use in isolated test environments first
3. Start with safe mode enabled
4. Monitor scan impact on target systems
5. Store results securely
6. Follow responsible disclosure for vulnerabilities

## Troubleshooting

### Permission Denied

Some scanning features require root/admin privileges:

```bash
sudo python main.py --target 192.168.1.1
```

### No Hosts Discovered

- Check network connectivity
- Verify firewall rules
- Increase timeout values
- Try different discovery methods

### CVE API Rate Limiting

The NVD API has rate limits. The tool includes:
- Built-in rate limiting
- Response caching
- Retry logic

## Development

### Adding New Modules

1. Create module in `modules/` directory
2. Implement required interfaces
3. Add to `main.py` orchestration
4. Update database schema if needed

### Testing

```bash
# Test against local services
python main.py --target 127.0.0.1

# Run with verbose logging
python main.py --target 192.168.1.1 --verbose
```

## License

MIT License - See LICENSE file for details

## Disclaimer

This tool is provided for educational and authorized security testing purposes only. The authors assume no liability for misuse or damage caused by this tool. Always ensure you have explicit permission before scanning any network.

## Support

For issues and feature requests, please use the GitHub issue tracker.

## Acknowledgments

- CVE data provided by NVD (National Vulnerability Database)
- Service signatures based on nmap and community contributions
# SecureScan
