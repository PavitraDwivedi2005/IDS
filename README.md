# Intrusion Detection System (IDS)

A lightweight, real-time Intrusion Detection System built with Python and Scapy. This project captures network traffic and detects malicious behaviors like Port Scanning and Packet Flooding (DoS) in real-time. It's designed to be modular, readable, and easy to run, making it ideal for understanding network security fundamentals and packet analysis.

## Features

- **Real-Time Packet Sniffing:** Captures IP/TCP network packets using Scapy.
- **Port Scan Detection:** Identifies anomalous behavior when a single source IP attempts to access multiple unique destination ports within a short timeframe.
- **High-Frequency Request Detection (Flooding):** Detects potential Denial of Service (DoS) attacks by counting the number of packets originating from a single source IP.
- **Configurable Thresholds:** Easily adjust detection sensitivity for both port scans and packet flooding within the detector configuration.
- **Alerting & Logging:**
  - Provides colored, human-readable terminal alerts.
  - Automatically logs all triggered alerts into `logs/alerts.log` with timestamps for later review.
- **Graceful Termination:** Safely exits and stops packet capture upon `Ctrl+C`.

## Technologies Used

- **Python 3:** Core programming language.
- **Scapy:** For capturing and dissecting network packets.
- **Logging Module:** For structured, persistent alert tracking.
- **Threading/Time Collections:** Utilizing `collections.defaultdict` and `deque` for memory-efficient tracking of timestamps and behaviors.

## Installation

### Prerequisites

- Python 3.x installed.
- Administrative or root privileges (required for packet sniffing).
- (Optional but recommended) A virtual environment.

### Steps

1. **Clone the repository:**
   ```bash
   git clone https://github.com/PavitraDwivedi2005/IDS.git
   cd IDS
   ```

2. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

## Usage

You need root/administrator privileges to capture packets on most operating systems.

To start the IDS on your default network interface:
```bash
sudo python main.py
```

To specify a particular network interface (e.g., `eth0` or `wlan0`):
```bash
sudo python main.py -i eth0
```

To stop the packet sniffer, simply press `Ctrl+C`.

## Example Alerts

When the system detects anomalous activity, you will see colored alerts in your terminal and logs appended to `logs/alerts.log`:

```
[2023-10-27 14:35:12] [ALERT] Possible Port Scan Detected from 192.168.1.50
[2023-10-27 14:38:45] [ALERT] Possible Flooding/DoS Activity from 10.0.0.12
```

## Testing

You can simulate attacks to verify that the IDS is working correctly. Run these tests from a *different* machine or terminal on the same network.

### 1. Simulating a Port Scan (using Nmap)
To trigger the port scan detection, run an aggressive Nmap scan against the machine running the IDS:
```bash
nmap -p 1-100 -T4 <IDS_IP_ADDRESS>
```
*The IDS should alert that a source IP is accessing many different ports rapidly.*

### 2. Simulating a Packet Flood / DoS (using Ping or Hping3)
To trigger the flooding detection, you can send a rapid burst of packets. Using `hping3` to flood TCP packets (requires root):
```bash
sudo hping3 -S --flood -V -p 80 <IDS_IP_ADDRESS>
```
*The IDS should alert about high-frequency requests from your IP.*

## Future Improvements

- **Protocol Support:** Add detection for UDP and ICMP-based attacks.
- **Deeper Packet Inspection:** Analyze packet payloads for known malicious signatures.
- **Automated Mitigation:** Integrate with `iptables` or a firewall system to automatically block offending IP addresses.
- **Dashboard Interface:** Build a web-based dashboard using Flask/FastAPI to visualize traffic and alerts in real-time.
