import time

class Colors:
    HEADER = '\033[95m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    GREEN = '\033[92m'
    WARNING = '\033[93m'
    FAIL = '\033[91m'
    ENDC = '\033[0m'
    BOLD = '\033[1m'

def print_alert(message, alert_type="WARNING"):
    """Prints colored alert messages to the console."""
    color = getattr(Colors, alert_type.upper(), Colors.WARNING)
    timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
    print(f"{color}[{timestamp}] {message}{Colors.ENDC}")

def print_info(message):
    """Prints general informational messages to the console."""
    timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
    print(f"{Colors.CYAN}[{timestamp}] [INFO] {message}{Colors.ENDC}")
