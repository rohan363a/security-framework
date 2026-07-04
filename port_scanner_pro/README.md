# CSS-CLaraSecurityScanner

Production-grade multithreaded port scanner with logging, reporting, and modular architecture.

## Features

✓ **Multithreaded Scanning** - Fast port enumeration using configurable thread pool  
✓ **Comprehensive Logging** - File and console logging with timestamps  
✓ **Report Generation** - JSON and CSV export formats  
✓ **Input Validation** - Robust hostname and port range validation  
✓ **Error Handling** - Graceful exception handling with detailed messages  
✓ **Enterprise-Ready** - Clean code, type hints, and proper documentation  

## Installation

```bash
# Clone repository
git clone <repo>
cd port_scanner_pro

# Create virtual environment
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt
```

## Gmail SMTP Setup

Create or edit the project root `.env` file and add your Gmail details:

```env
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USERNAME=yourgmail@gmail.com
SMTP_PASSWORD=your-gmail-app-password
SMTP_USE_TLS=true
MAIL_FROM=yourgmail@gmail.com
APP_BASE_URL=http://127.0.0.1:5000
```

Use a Gmail App Password, not your normal Gmail password.

## Usage

```bash
# Basic scan
python main.py 192.168.1.1 -s 1 -e 1000

# With custom threads and timeout
python main.py google.com -s 1 -e 65535 -t 200 -to 0.5

# Generate reports
python main.py 192.168.1.1 -s 1 -e 1000 -r json

# Show closed ports
python main.py localhost -s 1 -e 500 --show-closed
```

## Options

| Option | Short | Default | Description |
|--------|-------|---------|-------------|
| --start-port | -s | 1 | Starting port number |
| --end-port | -e | 1000 | Ending port number |
| --threads | -t | 100 | Number of threads |
| --timeout | -to | 1.0 | Connection timeout (seconds) |
| --report | -r | None | Report format: json, csv, both |
| --show-closed | | False | Display closed ports |

## Output

Logs are stored in `/logs/` directory with timestamps.  
Reports are saved in `/reports/` directory.
