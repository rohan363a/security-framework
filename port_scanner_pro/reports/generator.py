import json
from pathlib import Path
from datetime import datetime
from scanner.models import ScanResult
from core.logger import logger_instance


class ReportGenerator:
    """Generates scan reports in multiple formats."""
    
    def __init__(self, output_dir: str = "reports"):
        """
        Initialize report generator.
        
        Args:
            output_dir: Directory to save reports
        """
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(exist_ok=True)
    
    def generate_json_report(self, scan_result: ScanResult) -> str:
        """
        Generate JSON report.
        
        Args:
            scan_result: ScanResult object
            
        Returns:
            str: Path to generated report
        """
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        filename = f"scan_report_{scan_result.host}_{timestamp}.json"
        filepath = self.output_dir / filename
        
        report_data = {
            "metadata": {
                "scan_date": scan_result.start_time.isoformat(),
                "target": scan_result.host,
                "duration_seconds": scan_result.duration
            },
            "summary": {
                "total_ports_scanned": scan_result.total_ports_scanned,
                "open_ports_found": scan_result.total_open_ports
            },
            "open_ports": sorted(scan_result.open_ports)
        }
        
        with open(filepath, 'w') as f:
            json.dump(report_data, f, indent=2)
        
        logger_instance.info(f"JSON report saved: {filepath}")
        return str(filepath)
    
    def generate_csv_report(self, scan_result: ScanResult) -> str:
        """
        Generate CSV report.
        
        Args:
            scan_result: ScanResult object
            
        Returns:
            str: Path to generated report
        """
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        filename = f"scan_report_{scan_result.host}_{timestamp}.csv"
        filepath = self.output_dir / filename
        
        with open(filepath, 'w') as f:
            f.write("Host,Port,Status,Scan Time\n")
            for result in scan_result.port_results:
                if result.is_open:
                    status = "OPEN"
                    f.write(f"{result.host},{result.port},{status},{scan_result.duration:.2f}s\n")
        
        logger_instance.info(f"CSV report saved: {filepath}")
        return str(filepath)