
from pathlib import Path
from collections import defaultdict, deque
from datetime import datetime
from threading import Lock
import csv
import ipaddress
import subprocess
import time

import joblib
import pandas as pd

from scapy.all import AsyncSniffer, IP, TCP

import json
import os

# ==========================================
# 1. PROJECT CONFIGURATION
# ==========================================

BASE_DIR = Path("/home/vboxuser/linux-attack-detection")

MODEL_PATH = BASE_DIR / "models" / "random_forest_model.joblib"

LOG_FILE = BASE_DIR / "logs" / "detection_logs.csv"
LIVE_STATE_FILE = BASE_DIR / "logs" / "live_state.json"

MAX_RECENT_PACKETS = 100
MAX_RECENT_DETECTIONS = 30

INTERFACE = "br-70351f5be06c"
VICTIM_IP = "172.18.0.2"

ALLOWED_ATTACKERS = {"172.18.0.3"}

WINDOW_SIZE = 1

BLOCK_THRESHOLD = 80.0

AUTO_BLOCK_ENABLED = True

RULE_COMMENT = "linux-attack-detection-auto-block"

MALICIOUS_CLASSES = {"port_scan", "syn_flood"}

FEATURE_COLUMNS = [
    "packet_count",
    "syn_count",
    "unique_dst_ports",
    "total_bytes"
]


# ==========================================
# 2. LOAD TRAINED MODEL
# ==========================================

print("Loading Random Forest model...")

if not MODEL_PATH.exists():
    raise FileNotFoundError(f"Model not found: {MODEL_PATH}")

artifact = joblib.load(MODEL_PATH)

model = artifact["model"]
FEATURE_COLUMNS = artifact["feature_columns"]

print("Model loaded successfully!")


# ==========================================
# 3. INITIALIZE LOGGING
# ==========================================

BASE_DIR.joinpath("logs").mkdir(
    parents=True,
    exist_ok=True
)

LOG_FIELDS = [
    "timestamp",
    "source_ip",
    "prediction",
    "vote_share",
    "packet_count",
    "syn_count",
    "unique_dst_ports",
    "total_bytes",
    "response"
]


def log_detection(record):

    file_exists = LOG_FILE.exists() and LOG_FILE.stat().st_size > 0

    with LOG_FILE.open("a", newline="") as file:

        writer = csv.DictWriter(
            file,
            fieldnames=LOG_FIELDS
        )

        if not file_exists:
            writer.writeheader()

        writer.writerow(record)


# ==========================================
# 4. FIREWALL FUNCTIONS
# ==========================================

def is_approved_source(source_ip):

    try:

        address = ipaddress.ip_address(source_ip)

        return (
            address.version == 4
            and source_ip in ALLOWED_ATTACKERS
        )

    except ValueError:

        return False


def firewall_rule_exists(source_ip):

    command = [
        "iptables",
        "-C", "DOCKER-USER",
        "-s", source_ip,
        "-d", VICTIM_IP,
        "-m", "comment",
        "--comment", RULE_COMMENT,
        "-j", "DROP"
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True
    )

    return result.returncode == 0


def block_attacker(source_ip):

    if not is_approved_source(source_ip):

        return "BLOCK_SKIPPED_UNAPPROVED_SOURCE"

    try:

        if firewall_rule_exists(source_ip):

            return "ALREADY_BLOCKED"

        command = [
            "iptables",
            "-I", "DOCKER-USER", "1",
            "-s", source_ip,
            "-d", VICTIM_IP,
            "-m", "comment",
            "--comment", RULE_COMMENT,
            "-j", "DROP"
        ]

        result = subprocess.run(
            command,
            capture_output=True,
            text=True
        )

        if result.returncode != 0:

            return f"BLOCK_FAILED: {result.stderr.strip()}"

        print("\n[AUTO-RESPONSE] ATTACKER BLOCKED")
        print("Blocked IP:", source_ip)
        print("Victim IP:", VICTIM_IP)

        return "BLOCKED"

    except Exception as error:

        return f"BLOCK_FAILED: {str(error)}"


# ==========================================
# 5. SHARED LIVE TRAFFIC DATA
# ==========================================

lock = Lock()

state = {
    "start_time": None,
    "last_packet_time": None,
    "windows": {},

    # Dashboard data
    "monitoring": False,
    "total_packets_seen": 0,
    "recent_packets": deque(maxlen=MAX_RECENT_PACKETS),
    "recent_detections": deque(maxlen=MAX_RECENT_DETECTIONS),
    "last_classification": None,
    "last_packet_timestamp": None,
    "last_publish_monotonic": 0.0
}



def create_bucket():

    return {
        "packet_count": 0,
        "syn_count": 0,
        "total_bytes": 0,
        "destination_ports": set()
    }


def publish_live_state(force=False):

    current_time = time.monotonic()

    with lock:

        # Avoid writing the JSON file for every packet.
        if (
            not force
            and current_time - state["last_publish_monotonic"] < 0.25
        ):
            return

        state["last_publish_monotonic"] = current_time

        snapshot = {
            "updated_at": datetime.now().isoformat(timespec="seconds"),
            "monitoring": state["monitoring"],
            "interface": INTERFACE,
            "attacker_ips": sorted(ALLOWED_ATTACKERS),
            "victim_ip": VICTIM_IP,
            "model_name": model.__class__.__name__,
            "supported_classes": [str(label) for label in model.classes_],
            "malicious_classes": sorted(MALICIOUS_CLASSES),
            "automatic_blocking": AUTO_BLOCK_ENABLED,
            "window_size_seconds": WINDOW_SIZE,
            "block_threshold": BLOCK_THRESHOLD,
            "total_packets_seen": state["total_packets_seen"],
            "last_packet_timestamp": state["last_packet_timestamp"],
            "recent_packets": list(state["recent_packets"]),
            "recent_detections": list(state["recent_detections"]),
            "last_classification": state["last_classification"]
        }

    temporary_file = LIVE_STATE_FILE.with_suffix(".tmp")

    try:
        with temporary_file.open("w", encoding="utf-8") as file:
            json.dump(snapshot, file, indent=2)

        temporary_file.replace(LIVE_STATE_FILE)

    except OSError as error:
        print("[DASHBOARD] Could not publish live state:", error)


    # Write to a temporary file, then replace the old snapshot.
    temporary_file = LIVE_STATE_FILE.with_suffix(".tmp")

    try:
        with temporary_file.open("w", encoding="utf-8") as file:
            json.dump(snapshot, file, indent=2)

        temporary_file.replace(LIVE_STATE_FILE)

    except OSError as error:
        print("[DASHBOARD] Could not publish live state:", error)


    return {
        "packet_count": 0,
        "syn_count": 0,
        "total_bytes": 0,
        "destination_ports": set()
    }


# ==========================================
# 6. CONTINUOUS PACKET CAPTURE
# ==========================================


def process_packet(packet):

    if IP not in packet or TCP not in packet:
        return

    if packet[IP].dst != VICTIM_IP:
        return

    source_ip = packet[IP].src
    current_time = time.monotonic()

    packet_timestamp = datetime.now().isoformat(
        timespec="milliseconds"
    )

    packet_size = len(packet)

    with lock:

        if state["start_time"] is None:
            state["start_time"] = current_time

        state["last_packet_time"] = current_time
        state["last_packet_timestamp"] = packet_timestamp

        # Count captured packets
        state["total_packets_seen"] += 1

        # Store individual packet summary
        state["recent_packets"].append({
            "timestamp": packet_timestamp,
            "source_ip": source_ip,
            "destination_ip": packet[IP].dst,
            "protocol": "TCP",
            "source_port": int(packet[TCP].sport),
            "destination_port": int(packet[TCP].dport),
            "flags": str(packet[TCP].flags),
            "packet_size": packet_size
        })

        # Calculate one-second traffic window
        window = int(
            (current_time - state["start_time"]) // WINDOW_SIZE
        )

        window_data = state["windows"].setdefault(window, {})

        bucket = window_data.setdefault(
            source_ip, create_bucket()
        )

        # Feature 1: Total packet count
        bucket["packet_count"] += 1

        # Feature 2: SYN packet count
        if int(packet[TCP].flags) & 0x02:
            bucket["syn_count"] += 1

        # Feature 3: Total bytes
        bucket["total_bytes"] += packet_size

        # Feature 4: Unique destination ports
        bucket["destination_ports"].add(
            packet[TCP].dport
        )

    # Publish after releasing the lock
    publish_live_state()



# ==========================================
# 7. CLASSIFY TRAFFIC
# ==========================================

def classify_window(window, traffic):

    timestamp = datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    for source_ip, features in traffic.items():

        input_data = {
            "packet_count": features["packet_count"],
            "syn_count": features["syn_count"],
            "unique_dst_ports": len(
                features["destination_ports"]
            ),
            "total_bytes": features["total_bytes"]
        }

        dataframe = pd.DataFrame(
            [input_data],
            columns=FEATURE_COLUMNS
        )

        prediction = model.predict(dataframe)[0]

        probabilities = model.predict_proba(dataframe)[0]

        scores = sorted(
            [
                (str(label), float(score) * 100)
                for label, score in zip(
                    model.classes_, probabilities
                )
            ],
            key=lambda item: item[1],
            reverse=True
        )

        highest_vote = scores[0][1]

        response = "NO_ACTION_NORMAL"

        # ==================================
        # AUTOMATIC RESPONSE
        # ==================================

        if (
            AUTO_BLOCK_ENABLED
            and prediction in MALICIOUS_CLASSES
            and highest_vote >= BLOCK_THRESHOLD
        ):

            response = block_attacker(source_ip)

        elif prediction in MALICIOUS_CLASSES:

            response = "DETECTED_NOT_BLOCKED_LOW_CONFIDENCE"

        # ==================================
        # PRINT DETECTION RESULT
        # ==================================

        print("\n===================================")
        print("LIVE TRAFFIC DETECTION")
        print("===================================")

        print("Time:", timestamp)
        print("Source IP:", source_ip)

        print("Packet Count:", input_data["packet_count"])
        print("SYN Count:", input_data["syn_count"])

        print(
            "Unique Destination Ports:",
            input_data["unique_dst_ports"]
        )

        print("Total Bytes:", input_data["total_bytes"])

        if prediction == "normal":

            print("\nRESULT: NORMAL TRAFFIC")

        else:

            print("\nRESULT: ATTACK DETECTED")
            print("Attack Type:", prediction.upper())

        print(f"Highest class vote share: {highest_vote:.2f}%")

        print("\nClass Scores:")

        for label, score in scores:

            print(f"{label}: {score:.2f}%")

        print("\nAUTO-RESPONSE STATUS:", response)

        print("===================================")

        # ==================================
        # SAVE DETECTION LOG
        # ==================================

        log_detection({

            "timestamp": timestamp,
            "source_ip": source_ip,
            "prediction": prediction,
            "vote_share": round(highest_vote, 2),
            "packet_count": input_data["packet_count"],
            "syn_count": input_data["syn_count"],
            "unique_dst_ports": input_data["unique_dst_ports"],
            "total_bytes": input_data["total_bytes"],
            "response": response

        })

        # Prepare detection data for the dashboard
        detection_record = {
            "timestamp": timestamp,
            "source_ip": source_ip,
            "prediction": str(prediction),
            "vote_share": round(highest_vote, 2),
            "packet_count": input_data["packet_count"],
            "syn_count": input_data["syn_count"],
            "unique_dst_ports": input_data["unique_dst_ports"],
            "total_bytes": input_data["total_bytes"],
            "response": response,
            "class_scores": [
                {
                    "label": label,
                    "vote_share": round(score, 2)
                }
                for label, score in scores
            ]
        }

        # Update shared dashboard state
        with lock:
            state["last_classification"] = detection_record
            state["recent_detections"].appendleft(detection_record)

        # Immediately publish the latest detection
        publish_live_state(force=True)


# ==========================================
# 8. PROCESS COMPLETED WINDOWS
# ==========================================

def flush_ready_windows(force=False):

    ready_windows = []

    current_time = time.monotonic()

    with lock:

        if state["start_time"] is None:
            return

        elapsed = int(
            (current_time - state["start_time"]) // WINDOW_SIZE
        )

        idle = (
            state["last_packet_time"] is not None
            and current_time - state["last_packet_time"] >= WINDOW_SIZE
        )

        for window in sorted(state["windows"]):

            if force or window < elapsed or idle:

                traffic = state["windows"].pop(window)

                ready_windows.append((window, traffic))

    for window, traffic in ready_windows:

        classify_window(window, traffic)


# ==========================================
# 9. START LIVE DETECTION
# ==========================================


def start_detection():

    print("\n===================================")
    print("LINUX LIVE ATTACK DETECTOR")
    print("===================================")

    print("Interface:", INTERFACE)
    print("Victim IP:", VICTIM_IP)
    print("Window Size:", WINDOW_SIZE, "second(s)")
    print("Automatic Blocking:", AUTO_BLOCK_ENABLED)
    print("Blocking Threshold:", BLOCK_THRESHOLD, "%")

    sniffer = AsyncSniffer(
        iface=INTERFACE,
        filter="tcp",
        prn=process_packet,
        store=False
    )

    print("\nStarting continuous packet capture...")

    try:

        sniffer.start()

        with lock:
            state["monitoring"] = True

        publish_live_state(force=True)

        print("Monitoring network traffic...")
        print("Press Ctrl+C to stop.")

        while True:

            flush_ready_windows()

            time.sleep(0.1)

    except KeyboardInterrupt:

        print("\nStopping live detection...")

    finally:

        if sniffer.running:
            sniffer.stop()

        flush_ready_windows(force=True)

        with lock:
            state["monitoring"] = False

        publish_live_state(force=True)

        print("Live detection stopped.")


# ==========================================
# 10. PROGRAM ENTRY POINT
# ==========================================

if __name__ == "__main__":

    start_detection()
