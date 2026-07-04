import click
from port_scanner_pro.scanner.port_scanner import PortScanner
from port_scanner_pro.config.settings import ScannerConfig
from port_scanner_pro.utils.validators import InputValidator
from port_scanner_pro.utils.formatters import ResultFormatter
from port_scanner_pro.reports.generator import ReportGenerator
from port_scanner_pro.core.logger import logger_instance
from port_scanner_pro.core.exceptions import PortScannerException


@click.command()
@click.argument('host')
@click.option('--start-port', '-s', default=1, type=int, help='Starting port (default: 1)')
@click.option('--end-port', '-e', default=1000, type=int, help='Ending port (default: 1000)')
@click.option('--threads', '-t', default=100, type=int, help='Number of threads (default: 100)')
@click.option('--timeout', '-to', default=1.0, type=float, help='Connection timeout in seconds (default: 1.0)')
@click.option('--report', '-r', type=click.Choice(['json', 'csv', 'txt', 'both']), help='Generate report')
@click.option('--show-closed', is_flag=True, help='Show closed ports in output')
def scan_command(host, start_port, end_port, threads, timeout, report, show_closed):
    """
    Port Scanner - Scan for open ports on target host.

    Example:
        python cli.py 192.168.1.1 -s 1 -e 1000 -t 50
    """
    try:
        click.echo("\nValidating input...")
        resolved_host = InputValidator.validate_host(host)
        start_port, end_port = InputValidator.validate_port_range(start_port, end_port)

        click.echo(f"Host resolved: {host} -> {resolved_host}")

        config = ScannerConfig(
            num_threads=threads,
            connection_timeout=timeout,
            show_closed_ports=show_closed
        )

        scanner = PortScanner(config)
        click.echo("\nStarting scan...")
        scan_result = scanner.scan(resolved_host, start_port, end_port)


        ResultFormatter.print_summary(scan_result)
        ResultFormatter.print_open_ports(scan_result)

        # Interactive report generation prompt
        if not report:
            generate_report = click.prompt("Do you want to generate a report for this scan? (yes/no)", type=str, default="no")
            if generate_report.strip().lower() in ["yes", "y"]:
                # Ask for report type
                report_type = click.prompt("Select report type (json/csv/txt/both)", type=click.Choice(['json', 'csv', 'txt', 'both']), default="txt")
                report_gen = ReportGenerator()
                if report_type in ['json', 'both']:
                    report_gen.generate_json_report(scan_result)
                if report_type in ['csv', 'both']:
                    report_gen.generate_csv_report(scan_result)
                if report_type in ['txt', 'both']:
                    report_gen.generate_txt_report(scan_result)
        else:
            report_gen = ReportGenerator()
            if report in ['json', 'both']:
                report_gen.generate_json_report(scan_result)
            if report in ['csv', 'both']:
                report_gen.generate_csv_report(scan_result)
            if report in ['txt', 'both']:
                report_gen.generate_txt_report(scan_result)

        click.echo("Scan completed successfully!\n")

    except PortScannerException as e:
        click.echo(click.style(f"\nError: {str(e)}\n", fg='red'), err=True)
        raise SystemExit(1)
    except Exception as e:
        click.echo(click.style(f"\nUnexpected error: {str(e)}\n", fg='red'), err=True)
        logger_instance.exception("Unexpected error during scan")
        raise SystemExit(1)


if __name__ == '__main__':
    scan_command()
