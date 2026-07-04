from colorama import Fore, Style, init
from port_scanner_pro.scanner.models import ScanResult

init(autoreset=True)


class ResultFormatter:
    """Formats scan results for display and export."""

    @staticmethod
    def print_summary(scan_result: ScanResult):
        """
        Print formatted scan summary to console.

        Args:
            scan_result: ScanResult object
        """
        print(f"\n{Fore.CYAN}{'=' * 60}")
        print("SCAN SUMMARY")
        print(f"{'=' * 60}{Style.RESET_ALL}")

        print(f"{Fore.WHITE}Target Host     : {scan_result.host}")
        print(f"Scan Duration   : {scan_result.duration:.2f} seconds")
        print(f"Ports Scanned   : {scan_result.total_ports_scanned}")
        print(f"Open Ports      : {Fore.GREEN}{scan_result.total_open_ports}{Fore.WHITE}")
        print(f"{Fore.CYAN}{'=' * 60}{Style.RESET_ALL}\n")

    @staticmethod
    def print_open_ports(scan_result: ScanResult):
        """
        Print list of open ports.

        Args:
            scan_result: ScanResult object
        """
        open_ports = scan_result.open_ports

        if not open_ports:
            print(f"{Fore.YELLOW}No open ports found.{Style.RESET_ALL}\n")
            return

        print(f"\n{Fore.GREEN}OPEN PORTS:{Style.RESET_ALL}")
        print(f"{Fore.CYAN}{'-' * 60}{Style.RESET_ALL}")


        # Map port to PortResult for details
        port_details = {r.port: r for r in scan_result.port_results if r.is_open}
        for port in sorted(open_ports):
            result = port_details[port]
            # First line: Port and Service
            line = f"{Fore.GREEN}  Port {port:5d} is OPEN"
            if result.service:
                line += f" | Service: {Fore.CYAN}{result.service}{Style.RESET_ALL}"
            print(line)
            # Second line: Banner/Version (if available)
            if result.banner:
                print(f"    {Fore.YELLOW}{result.banner}{Style.RESET_ALL}")

        print(f"{Fore.CYAN}{'-' * 60}{Style.RESET_ALL}\n")

    @staticmethod
    def export_json(scan_result: ScanResult) -> dict:
        """
        Export results as dictionary (for JSON serialization).

        Args:
            scan_result: ScanResult object

        Returns:
            dict: Results as dictionary
        """
        return {
            "host": scan_result.host,
            "start_time": scan_result.start_time.isoformat(),
            "end_time": scan_result.end_time.isoformat(),
            "duration_seconds": scan_result.duration,
            "total_ports_scanned": scan_result.total_ports_scanned,
            "total_open_ports": scan_result.total_open_ports,
            "open_ports": sorted(scan_result.open_ports),
            "details": [
                {
                    "port": result.port,
                    "is_open": result.is_open,
                    "service": result.service
                }
                for result in scan_result.port_results if result.is_open
            ]
        }
