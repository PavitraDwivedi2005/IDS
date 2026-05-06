import time
import logging
from collections import defaultdict, deque
from utils.helpers import print_alert

class IntrusionDetector:
    def __init__(self, port_scan_threshold=15, flood_threshold=100, time_window=10):
        """
        Initialize the Intrusion Detector with configurable thresholds.
        
        :param port_scan_threshold: Number of unique ports accessed within time_window to trigger an alert.
        :param flood_threshold: Number of packets sent within time_window to trigger an alert.
        :param time_window: Time window in seconds for tracking behavior.
        """
        self.port_scan_threshold = port_scan_threshold
        self.flood_threshold = flood_threshold
        self.time_window = time_window
        
        # Data structures for detection
        # Format: {src_ip: deque([(timestamp, dst_port), ...])}
        self.port_scans = defaultdict(deque)
        
        # Format: {src_ip: deque([timestamp, ...])}
        self.packet_counts = defaultdict(deque)

        # Setup logging module to log alerts into a file
        self.logger = logging.getLogger("IDS_Alerts")
        self.logger.setLevel(logging.WARNING)
        
        # Prevent adding duplicate handlers if instantiated multiple times
        if not self.logger.handlers:
            fh = logging.FileHandler('logs/alerts.log')
            formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')
            fh.setFormatter(formatter)
            self.logger.addHandler(fh)

    def analyze_packet(self, src_ip, dst_port):
        """
        Main entry point for packet analysis.
        """
        current_time = time.time()
        
        self._check_port_scan(src_ip, dst_port, current_time)
        self._check_flood(src_ip, current_time)

    def _check_port_scan(self, src_ip, dst_port, current_time):
        """
        Detects possible port scans by tracking unique destination ports accessed by a source IP.
        """
        # Append current packet's destination port
        self.port_scans[src_ip].append((current_time, dst_port))
        
        # Prevent memory growth by removing old entries outside the time window
        while self.port_scans[src_ip] and self.port_scans[src_ip][0][0] < current_time - self.time_window:
            self.port_scans[src_ip].popleft()
            
        # Count unique ports
        unique_ports = {port for _, port in self.port_scans[src_ip]}
        
        if len(unique_ports) >= self.port_scan_threshold:
            alert_msg = f"[ALERT] Possible Port Scan Detected from {src_ip}"
            print_alert(alert_msg, "FAIL")
            self.logger.warning(alert_msg)
            
            # Clear tracking for this IP to prevent alert spamming for the same scan
            self.port_scans[src_ip].clear()

    def _check_flood(self, src_ip, current_time):
        """
        Detects possible packet flooding / DoS attacks by counting packets from a source IP.
        """
        # Append current packet timestamp
        self.packet_counts[src_ip].append(current_time)
        
        # Prevent memory growth by removing old entries outside the time window
        while self.packet_counts[src_ip] and self.packet_counts[src_ip][0] < current_time - self.time_window:
            self.packet_counts[src_ip].popleft()
            
        if len(self.packet_counts[src_ip]) >= self.flood_threshold:
            alert_msg = f"[ALERT] Possible Flooding/DoS Activity from {src_ip}"
            print_alert(alert_msg, "FAIL")
            self.logger.warning(alert_msg)
            
            # Clear tracking for this IP to prevent alert spamming
            self.packet_counts[src_ip].clear()
