"""
CSS-CLaraSecurityScanner - Web Entry Point
"""

from port_scanner_pro.webapp import app


if __name__ == "__main__":
    app.run(debug=True)
