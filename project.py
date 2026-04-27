from scapy.all import sniff, IP, TCP, UDP, ICMP
from datetime import datetime
import logging

# ---------------------------
# Logging Setup
# ---------------------------
logging.basicConfig(
    filename="threat_log.txt",
    level=logging.INFO,
    format="%(asctime)s - %(message)s"
)

# ---------------------------
# Threat Detection Settings
# ---------------------------
suspicious_ips = ["192.168.1.50", "10.0.0.25"]
port_scan_counter = {}

PORT_SCAN_THRESHOLD = 10

# ---------------------------
# Threat Detection Function
# ---------------------------
def detect_threat(packet):

    if packet.haslayer(IP):

        src_ip = packet[IP].src
        dst_ip = packet[IP].dst

        print(f"[INFO] Packet: {src_ip} -> {dst_ip}")

        # --------------------------------
        # Suspicious IP Detection
        # --------------------------------
        if src_ip in suspicious_ips:
            alert = f"ALERT: Suspicious IP Detected - {src_ip}"
            print(alert)
            logging.info(alert)

        # --------------------------------
        # Port Scan Detection
        # --------------------------------
        if packet.haslayer(TCP):

            dst_port = packet[TCP].dport

            key = (src_ip)

            if key not in port_scan_counter:
                port_scan_counter[key] = set()

            port_scan_counter[key].add(dst_port)

            if len(port_scan_counter[key]) > PORT_SCAN_THRESHOLD:
                alert = f"ALERT: Possible Port Scan from {src_ip}"
                print(alert)
                logging.info(alert)

        # --------------------------------
        # ICMP Flood Detection
        # --------------------------------
        if packet.haslayer(ICMP):
            alert = f"WARNING: ICMP Packet Detected from {src_ip}"
            print(alert)
            logging.info(alert)

# ---------------------------
# Sniffer Function
# ---------------------------
def start_sniffer():

    print("Starting Network Sniffer...")
    print("Press CTRL+C to stop\n")

    sniff(
        prn=detect_threat,
        store=False
    )

# ---------------------------
# Main Execution
# ---------------------------
if __name__ == "__main__":
    start_sniffer()
