import click
import json
from scanner.port_scanner import PortScanner
from config.settings import ScannerConfig
from utils.validators import InputValidator
from utils.formatters import ResultFormatter
from reports.generator import ReportGenerator
from core.logger import logger_instance
from core.exceptions import PortScannerException


@click.command()
@click.argument('host')
@click.option('--start-port', '-s', default=1, type=int, help='Starting port (default: 1)')
@click.option('--end-port', '-e', default=1000, type=int, help='Ending port (default: 1000)')
@click.option('--threads', '-t', default=100, type=int, help='Number of threads (default: 100)')
@click.option('--timeout', '-to', default=1.0, type=float, help='Connection timeout in seconds (default: 1.0)')
@click.option('--report', '-r', type=click.Choice(['json', 'csv', 'both']), help='Generate report')
@click.option('--show-closed', is_flag=True, help='Show closed ports in output')
def scan_command(host, start_port, end_port, threads, timeout, report, show_closed):
    """
    Port Scanner - Scan for open ports on target host.
    
    Example:
        python cli.py 192.168.1.1 -s 1 -e 1000 -t 50
    """
    try:
        # Validate inputs
        click.echo(f"\n🔍 Validating input...")
        resolved_host = InputValidator.validate_host(host)
        start_port, end_port = InputValidator.validate_port_range(start_port, end_port)
        
        click.echo(f"✓ Host resolved: {host} -> {resolved_host}")
        
        # Configure scanner
        config = ScannerConfig(
            num_threads=threads,
            connection_timeout=timeout,
            show_closed_ports=show_closed
        )
        
        # Run scan
        scanner = PortScanner(config)
        click.echo(f"\n⏱️  Starting scan...")
        scan_result = scanner.scan(resolved_host, start_port, end_port)
        
        # Display results
        ResultFormatter.print_summary(scan_result)
        ResultFormatter.print_open_ports(scan_result)
        
        # Generate reports
        if report:
            report_gen = ReportGenerator()
            if report in ['json', 'both']:
                report_gen.generate_json_report(scan_result)
            if report in ['csv', 'both']:
                report_gen.generate_csv_report(scan_result)
        
        click.echo("✓ Scan completed successfully!\n")
        
    except PortScannerException as e:
        click.echo(click.style(f"\n❌ Error: {str(e)}\n", fg='red'), err=True)
        raise SystemExit(1)
    except Exception as e:
        click.echo(click.style(f"\n❌ Unexpected error: {str(e)}\n", fg='red'), err=True)
        logger_instance.exception("Unexpected error during scan")
        raise SystemExit(1)


if __name__ == '__main__':
    scan_command()