
from collections import defaultdict
from pathlib import Path
import csv

from scapy.all import PcapReader, IP, TCP


# ==========================================
# 1. PROJECT CONFIGURATION
# ==========================================

BASE_DIR = Path.home() / "linux-attack-detection"
DATA_DIR = BASE_DIR / "data"
OUTPUT_FILE = DATA_DIR / "features.csv"

VICTIM_IP = "172.18.0.2"
WINDOW_SIZE = 1

CAPTURES = {
    # Normal traffic
    "normal_traffic.pcap": "normal",
    "normal_2.pcap": "normal",
    "normal_3.pcap": "normal",
    "normal_4.pcap": "normal",
    "normal_5.pcap": "normal",
    "normal_6.pcap": "normal",

    # Port scan traffic
    "nmap_scan.pcap": "port_scan",
    "nmap_scan_extended.pcap": "port_scan",
    "scan_3.pcap": "port_scan",
    "scan_4.pcap": "port_scan",
    "scan_5.pcap": "port_scan",
    "scan_6.pcap": "port_scan",
    "scan_7.pcap": "port_scan",
    "scan_8.pcap": "port_scan",
    "scan_9.pcap": "port_scan",

    # SYN flood traffic
    "syn_flood.pcap": "syn_flood",
    "syn_flood_extended.pcap": "syn_flood",
"flood_3.pcap": "syn_flood",
"flood_4.pcap": "syn_flood",
"flood_5.pcap": "syn_flood",
"flood_6.pcap": "syn_flood"
}
def extract_features(filename, label):

    filepath = DATA_DIR / filename

    if not filepath.exists():
        raise FileNotFoundError(f"File not found: {filepath}")

    print(f"\nProcessing: {filename}")

    buckets = defaultdict(lambda: {
        "packet_count": 0,
        "syn_count": 0,
        "total_bytes": 0,
        "destination_ports": set()
    })

    first_timestamp = None
    total_packets_read = 0

    reader = PcapReader(str(filepath))

    try:
        for packet in reader:

            total_packets_read += 1

            if IP not in packet or TCP not in packet:
                continue

            # Only packets travelling towards the victim
            if packet[IP].dst != VICTIM_IP:
                continue

            timestamp = float(packet.time)

            if first_timestamp is None:
                first_timestamp = timestamp

            window = int(
                (timestamp - first_timestamp) // WINDOW_SIZE
            )

            source_ip = packet[IP].src

            bucket = buckets[(source_ip, window)]

            # Feature 1: Packet count
            bucket["packet_count"] += 1

            # Feature 2: SYN count
            if int(packet[TCP].flags) & 0x02:
                bucket["syn_count"] += 1

            # Feature 3: Total bytes
            bucket["total_bytes"] += len(packet)

            # Feature 4: Unique destination ports
            bucket["destination_ports"].add(
                packet[TCP].dport
            )

    finally:
        reader.close()

    # ======================================
    # 3. GENERATE DATASET ROWS
    # ======================================

    rows = []

    for (source_ip, window), features in buckets.items():

        rows.append({
            "pcap_file": filename,
            "source_ip": source_ip,
            "window_start_s": window * WINDOW_SIZE,
            "packet_count": features["packet_count"],
            "syn_count": features["syn_count"],
            "unique_dst_ports": len(
                features["destination_ports"]
            ),
            "total_bytes": features["total_bytes"],
            "label": label
        })

    print(f"Packets read: {total_packets_read}")
    print(f"Feature rows generated: {len(rows)}")

    return rows


# ==========================================
# 4. MAIN FUNCTION
# ==========================================

def main():

    all_rows = []

    for filename, label in CAPTURES.items():

        rows = extract_features(filename, label)

        all_rows.extend(rows)

    if not all_rows:
        print("No matching packets found.")
        return

    fieldnames = [
        "pcap_file",
        "source_ip",
        "window_start_s",
        "packet_count",
        "syn_count",
        "unique_dst_ports",
        "total_bytes",
        "label"
    ]

    with open(OUTPUT_FILE, "w", newline="") as file:

        writer = csv.DictWriter(
            file,
            fieldnames=fieldnames
        )

        writer.writeheader()
        writer.writerows(all_rows)

    print("\n===================================")
    print("FEATURE EXTRACTION COMPLETED")
    print("===================================")

    print(f"Total rows: {len(all_rows)}")
    print(f"Dataset saved at: {OUTPUT_FILE}")


# ==========================================
# 5. PROGRAM ENTRY POINT
# ==========================================

if __name__ == "__main__":
    main()
