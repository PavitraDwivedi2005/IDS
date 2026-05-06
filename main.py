import os
import argparse
from packet_sniffer import PacketSniffer
from utils.helpers import print_info

def ensure_directories():
    """
    Ensure that required directories like 'logs' exist before running.
    """
    if not os.path.exists('logs'):
        os.makedirs('logs')
        print_info("Created logs directory.")

def main():
    """
    Main entry point for the IDS application.
    """
    # Set up argument parsing for configurable interfaces
    parser = argparse.ArgumentParser(description="Real-time Intrusion Detection System (IDS)")
    parser.add_argument(
        '-i', '--interface', 
        type=str, 
        help='Network interface to sniff on (e.g., eth0, wlan0)', 
        default=None
    )
    args = parser.parse_args()

    # Create logs directory if it doesn't exist
    ensure_directories()

    # Initialize and start the packet sniffer
    sniffer = PacketSniffer(interface=args.interface)
    sniffer.start()

if __name__ == "__main__":
    main()
