import json
import re
from pathlib import Path
from datetime import datetime
from port_scanner_pro.scanner.models import ScanResult
from port_scanner_pro.core.logger import logger_instance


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
            "open_ports": [
                {
                    "port": r.port,
                    "service": r.service,
                    "banner": r.banner
                }
                for r in scan_result.port_results if r.is_open
            ]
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
            f.write("Host,Port,Status,Service,Banner,Scan Time\n")
            for result in scan_result.port_results:
                if result.is_open:
                    status = "OPEN"
                    service = result.service or ""
                    banner = result.banner or ""
                    f.write(f"{result.host},{result.port},{status},{service},{banner},{scan_result.duration:.2f}s\n")
        
        logger_instance.info(f"CSV report saved: {filepath}")
        return str(filepath)

    def generate_txt_report(self, scan_result: ScanResult) -> str:
        """
        Generate plain text report.

        Args:
            scan_result: ScanResult object

        Returns:
            str: Path to generated report
        """
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        filename = f"scan_report_{scan_result.host}_{timestamp}.txt"
        filepath = self.output_dir / filename

        lines = [
            "CSS-CLaraSecurityScanner Report",
            "=" * 50,
            f"Scan Date: {scan_result.start_time.isoformat()}",
            f"Target: {scan_result.host}",
            f"Duration: {scan_result.duration:.2f} seconds",
            f"Total Ports Scanned: {scan_result.total_ports_scanned}",
            f"Open Ports Found: {scan_result.total_open_ports}",
            "",
            "Open Ports",
            "-" * 50,
        ]


        if scan_result.open_ports:
            # Map port to PortResult for details
            port_details = {r.port: r for r in scan_result.port_results if r.is_open}
            for port in sorted(scan_result.open_ports):
                result = port_details[port]
                line = f"Port {port}: OPEN"
                if result.service:
                    line += f" | Service: {result.service}"
                if result.banner:
                    line += f" | Banner: {result.banner}"
                lines.append(line)
        else:
            lines.append("No open ports found.")

        with open(filepath, 'w') as f:
            f.write("\n".join(lines) + "\n")

        logger_instance.info(f"TXT report saved: {filepath}")
        return str(filepath)

    def generate_pdf_report(self, scan: dict, risk_score: int) -> str:
        """Generate a PDF security report from a saved web scan row."""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        safe_target = re.sub(r"[^A-Za-z0-9._-]+", "_", scan["target"]).strip("_") or "target"
        filename = f"Security_Report_{safe_target}_{timestamp}.pdf"
        filepath = self.output_dir / filename

        pdf = _SimplePDF(title="CSS-ClaraSecurityScanner Security Report")
        risk_label = "CRITICAL" if risk_score >= 8 else "MODERATE" if risk_score >= 5 else "LOW"

        pdf.heading("CSS-ClaraSecurityScanner")
        pdf.subheading("Security Scan Report")
        pdf.text(f"Target: {scan['target']}")
        pdf.text(f"Scan Date: {scan['created_at'][:19].replace('T', ' ')}")
        pdf.text(f"Status: Completed")
        pdf.space(12)

        pdf.section("Executive Summary")
        pdf.text(f"Total Ports Scanned: {scan['total_ports_scanned']}")
        pdf.text(f"Open Ports Found: {scan['total_open_ports']}")
        pdf.text(f"Duration: {float(scan['duration_seconds']):.2f} seconds")
        pdf.text(f"Risk Score: {risk_score}/10 ({risk_label})")
        pdf.space(12)

        pdf.section("Detected Services")
        rows = [["Port", "Service", "Software", "Version", "Risk"]]
        for item in scan.get("open_port_details", []):
            port = int(item.get("port", 0))
            rows.append(
                [
                    str(port),
                    str(item.get("service") or "unknown").upper(),
                    str(item.get("server") or "Not disclosed"),
                    str(item.get("version") or "Not disclosed"),
                    self._port_risk_label(port),
                ]
            )
        if len(rows) == 1:
            rows.append(["-", "No open services detected", "-", "-", "Low"])
        pdf.table(rows, [52, 86, 150, 120, 70])
        pdf.space(12)

        pdf.section("Assessment")
        cve_findings = scan.get("cve_findings", [])
        if risk_score >= 8:
            pdf.text("This target has a critical risk profile based on exposed services.")
            pdf.text("Review every exposed service, restrict access, and patch software versions urgently.")
        elif risk_score >= 5:
            pdf.text("This target has a moderate risk profile.")
            pdf.text("Review exposed services and confirm only required ports are available.")
        else:
            pdf.text("This target has a low risk profile based on the current scan.")
            pdf.text("Continue monitoring and keep services updated.")
        if cve_findings:
            pdf.text(f"NVD vulnerability intelligence found {len(cve_findings)} CVE match(es) for detected service versions.")
        pdf.space(10)

        pdf.section("Vulnerability Intelligence")
        if cve_findings:
            for finding in cve_findings[:8]:
                score = float(finding.get("score") or 0.0)
                product = f"{finding.get('server', 'Unknown')} {finding.get('version', '')}".strip()
                pdf.finding_title(f"{finding.get('id', 'CVE')} - {finding.get('severity', 'UNKNOWN')} ({score:.1f})")
                pdf.labeled_text("Affected Service", f"{product} on port {finding.get('port', '-')}")
                if finding.get("friendly_summary"):
                    pdf.labeled_text("Summary", finding.get("friendly_summary"))
                else:
                    pdf.labeled_text("Summary", finding.get("description", "No description available"))
                pdf.labeled_text("Action", finding.get("recommendation", "Review vendor guidance and patch if affected."))
                pdf.labeled_text("Reference", finding.get("reference_url", ""))
                pdf.space(10)
        else:
            pdf.text("No matching CVEs were found for detected service/version fingerprints, or version data was not available.")
        pdf.space(10)

        pdf.section("Recommendations")
        recommendations = self._recommendations(scan, cve_findings)
        for item in recommendations:
            pdf.bullet(item)
        pdf.space(12)

        pdf.keep_together(118)
        pdf.section("Contact CSS-ClaraSecurityScanner")
        pdf.text("Email: clara.securityscanner@gmail.com")
        pdf.text("Phone: +91 98765 43210")
        pdf.text("Website Contact Page: Open the landing page and use the Contact Us section.")
        pdf.text("Contact Link: http://127.0.0.1:5000/#contact")

        filepath.write_bytes(pdf.render())
        logger_instance.info(f"PDF report saved: {filepath}")
        return str(filepath)

    def _port_risk_label(self, port: int) -> str:
        if port in {21, 22, 23, 80, 445, 3389}:
            return "High"
        if port in {443, 993, 995}:
            return "Low"
        return "Medium"

    def _recommendations(self, scan: dict, cve_findings: list[dict]) -> list[str]:
        recommendations = [
            "Close unused ports and remove unnecessary services.",
            "Restrict administrative services to trusted IP addresses.",
            "Keep exposed service software patched and supported.",
            "Repeat scans after configuration changes.",
        ]
        for finding in cve_findings[:4]:
            recommendation = finding.get("recommendation")
            if recommendation and recommendation not in recommendations:
                recommendations.insert(0, recommendation)
        return recommendations


class _SimplePDF:
    """Tiny dependency-free PDF writer for text/table security reports."""

    def __init__(self, title: str):
        self.title = title
        self.pages = []
        self.commands = []
        self.y = 742
        self._new_page()

    def _new_page(self):
        if self.commands:
            self.pages.append("\n".join(self.commands))
        self.commands = [
            "1 1 1 rg 0 0 612 792 re f",
            "0.12 0.71 1.00 rg 0 760 612 32 re f",
            "0.07 0.10 0.16 rg",
        ]
        self.y = 728

    def _ensure_space(self, amount: int):
        if self.y - amount < 48:
            self._new_page()

    def keep_together(self, amount: int):
        self._ensure_space(amount)

    def heading(self, text: str):
        self._ensure_space(42)
        self._text(text, 50, self.y, 24, bold=True)
        self.y -= 34

    def subheading(self, text: str):
        self._ensure_space(32)
        self._text(text, 50, self.y, 18, bold=True, color=(0.05, 0.45, 0.65))
        self.y -= 30

    def section(self, text: str):
        self._ensure_space(34)
        self._text(text, 50, self.y, 15, bold=True, color=(0.05, 0.38, 0.56))
        self.y -= 24

    def text(self, text: str):
        for line in self._wrap(str(text), 92):
            self._ensure_space(18)
            self._text(line, 50, self.y, 11)
            self.y -= 17

    def finding_title(self, text: str):
        self._ensure_space(24)
        self.commands.append(f"0.90 0.96 1.00 rg 50 {self.y - 7} 508 22 re f")
        self.commands.append(f"0.68 0.80 0.92 RG 50 {self.y - 7} 508 22 re S")
        self._text(str(text), 58, self.y, 11.5, bold=True, color=(0.05, 0.28, 0.42))
        self.y -= 28

    def labeled_text(self, label: str, text: str):
        label_text = f"{label}:"
        lines = self._wrap(str(text), 74)
        for index, line in enumerate(lines):
            self._ensure_space(18)
            if index == 0:
                self._text(label_text, 58, self.y, 10.5, bold=True, color=(0.05, 0.38, 0.56))
                self._text(line, 160, self.y, 10.5)
            else:
                self._text(line, 160, self.y, 10.5)
            self.y -= 16

    def bullet(self, text: str):
        for index, line in enumerate(self._wrap(str(text), 86)):
            self._ensure_space(18)
            prefix = "- " if index == 0 else "  "
            self._text(prefix + line, 62, self.y, 11)
            self.y -= 17

    def space(self, amount: int):
        self.y -= amount

    def table(self, rows: list[list[str]], widths: list[int]):
        row_height = 24
        table_width = sum(widths)
        for row_index, row in enumerate(rows):
            self._ensure_space(row_height + 8)
            fill = "0.88 0.95 1.00" if row_index == 0 else "1 1 1"
            self.commands.append(f"{fill} rg 50 {self.y - 17} {table_width} {row_height} re f")
            self.commands.append(f"0.70 0.78 0.88 RG 50 {self.y - 17} {table_width} {row_height} re S")
            x_line = 50
            for width in widths[:-1]:
                x_line += width
                self.commands.append(f"0.70 0.78 0.88 RG {x_line} {self.y - 17} m {x_line} {self.y + 7} l S")
            x = 58
            for cell, width in zip(row, widths):
                value = self._fit(str(cell), max(8, int(width / 6)))
                self._text(value, x, self.y - 1, 9.5, bold=row_index == 0, color=(0.07, 0.10, 0.16))
                x += width
            self.y -= row_height

    def _text(self, text: str, x: int, y: int, size: float, bold: bool = False, color=(0.07, 0.10, 0.16)):
        font = "F2" if bold else "F1"
        escaped = self._escape(text)
        r, g, b = color
        self.commands.append(f"{r:.2f} {g:.2f} {b:.2f} rg BT /{font} {size} Tf {x} {y} Td ({escaped}) Tj ET")

    def _escape(self, text: str) -> str:
        return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")

    def _wrap(self, text: str, limit: int) -> list[str]:
        words = text.split()
        lines = []
        current = ""
        for word in words:
            candidate = f"{current} {word}".strip()
            if len(candidate) > limit and current:
                lines.append(current)
                current = word
            else:
                current = candidate
        if current:
            lines.append(current)
        return lines or [""]

    def _fit(self, text: str, limit: int) -> str:
        return text if len(text) <= limit else text[: max(0, limit - 3)] + "..."

    def render(self) -> bytes:
        if self.commands:
            self.pages.append("\n".join(self.commands))
            self.commands = []

        objects = ["<< /Type /Catalog /Pages 2 0 R >>"]
        kids = []
        page_objects = []
        next_obj = 3
        font_regular_id = 3 + (2 * len(self.pages))
        font_bold_id = font_regular_id + 1
        for content in self.pages:
            page_id = next_obj
            content_id = next_obj + 1
            next_obj += 2
            kids.append(f"{page_id} 0 R")
            stream = content.encode("latin-1", errors="replace")
            page_objects.append((page_id, f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 {font_regular_id} 0 R /F2 {font_bold_id} 0 R >> >> /Contents {content_id} 0 R >>"))
            page_objects.append((content_id, f"<< /Length {len(stream)} >>\nstream\n{content}\nendstream"))

        objects.append(f"<< /Type /Pages /Kids [{' '.join(kids)}] /Count {len(kids)} >>")
        for _, obj in page_objects:
            objects.append(obj)
        objects.append("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
        objects.append("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>")

        pdf = bytearray(b"%PDF-1.4\n")
        offsets = [0]
        for index, obj in enumerate(objects, start=1):
            offsets.append(len(pdf))
            pdf.extend(f"{index} 0 obj\n{obj}\nendobj\n".encode("latin-1", errors="replace"))
        xref = len(pdf)
        pdf.extend(f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode("ascii"))
        for offset in offsets[1:]:
            pdf.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
        pdf.extend(f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode("ascii"))
        return bytes(pdf)
