from scapy.all import sniff, IP, TCP
from detector import IntrusionDetector
from utils.helpers import print_info, print_alert

class PacketSniffer:
    def __init__(self, interface=None):
        self.interface = interface
        self.detector = IntrusionDetector()

    def packet_callback(self, packet):
        """
        Callback function executed for every captured packet.
        Extracts IP and TCP information and passes it to the detector module.
        """
        try:
            # We are only interested in IP and TCP packets for now
            if packet.haslayer(IP) and packet.haslayer(TCP):
                src_ip = packet[IP].src
                dst_port = packet[TCP].dport
                
                # Pass packet information to the detector
                self.detector.analyze_packet(src_ip, dst_port)
        except Exception as e:
            # We fail silently on individual packet parsing errors to not crash the sniffer
            pass

    def start(self):
        """
        Starts the packet sniffing process.
        """
        try:
            interface_name = self.interface if self.interface else 'Default'
            print_info(f"Starting packet sniffer on interface: {interface_name}")
            print_info("Press Ctrl+C to stop.")
            
            # Start sniffing using scapy's sniff() function
            # store=False ensures we don't hold packets in memory indefinitely
            sniff(iface=self.interface, prn=self.packet_callback, store=False)
            
        except KeyboardInterrupt:
            print_info("Gracefully exiting packet sniffer...")
        except PermissionError:
            print_alert("Permission denied: You need administrator/root privileges to capture packets.", "FAIL")
        except Exception as e:
            print_alert(f"An unexpected error occurred during sniffing: {e}", "FAIL")
