from flask import Flask, request, jsonify, send_from_directory, send_file
import os
import joblib
import pandas as pd
import numpy as np
import threading
from collections import deque
from scapy.all import AsyncSniffer, conf, IP, TCP, UDP, ICMP

app = Flask(__name__)

# Project folders
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FRONTEND_DIR = os.path.join(BASE_DIR, "frontend")
BACKEND_DIR = os.path.join(BASE_DIR, "backend")
REPORT_DIR = os.path.join(BASE_DIR, "reports")

# Load trained model
model = joblib.load(os.path.join(BACKEND_DIR, "intrusion_model.pkl"))
feature_names = joblib.load(os.path.join(BACKEND_DIR, "feature_names.pkl"))

# Live monitoring settings
WIFI_INTERFACE_INDEX = 16
packet_count = 0
recent_packets = deque(maxlen=50)
monitor_lock = threading.Lock()
sniffer = None


# Identify network protocol
def get_protocol(packet):
    if packet.haslayer(TCP):
        return "TCP"
    elif packet.haslayer(UDP):
        return "UDP"
    elif packet.haslayer(ICMP):
        return "ICMP"
    return "OTHER"


# Process captured packets
def process_packet(packet):
    global packet_count

    if IP in packet:
        packet_info = {
            "source_ip": packet[IP].src,
            "destination_ip": packet[IP].dst,
            "protocol": get_protocol(packet),
            "packet_size": len(packet),
        }

        with monitor_lock:
            packet_count += 1
            recent_packets.appendleft(packet_info)


# Home page
@app.route("/")
def home():
    return send_from_directory(FRONTEND_DIR, "index.html")

@app.route("/style.css")
def style():
    return send_from_directory(FRONTEND_DIR, "style.css")

@app.route("/script.js")
def script():
    return send_from_directory(FRONTEND_DIR, "script.js")

# CSV prediction
@app.route("/predict", methods=["POST"])
def predict():
    try:
        if "file" not in request.files:
            return jsonify({"error": "Please upload a CSV file"}), 400

        file = request.files["file"]

        if file.filename == "":
            return jsonify({"error": "No file selected"}), 400

        if not file.filename.lower().endswith(".csv"):
            return jsonify({"error": "Please upload a CSV file"}), 400

        data = pd.read_csv(file, nrows=5000)

        if "Label" in data.columns:
            data = data.drop(columns=["Label"])

        missing = [col for col in feature_names if col not in data.columns]

        if missing:
            return jsonify({
                "error": "CSV columns do not match the training dataset",
                "missing_columns": missing[:10]
            }), 400

        X = data[feature_names].copy()
        X = X.replace([np.inf, -np.inf], np.nan)
        X = X.apply(pd.to_numeric, errors="coerce")
        X = X.fillna(X.median())
        X = X.fillna(0)
        X = X.clip(lower=-1e30, upper=1e30)

        predictions = model.predict(X)

        attack_count = int(np.sum(predictions == 1))
        benign_count = int(np.sum(predictions == 0))

        report_data = data.copy()
        report_data["Prediction"] = np.where(
            predictions == 1,
            "DDoS Attack",
            "BENIGN"
        )

        os.makedirs(REPORT_DIR, exist_ok=True)

        report_path = os.path.join(
            REPORT_DIR,
            "prediction_report.csv"
        )

        report_data.to_csv(report_path, index=False)

        return jsonify({
            "status": "Success",
            "total_records": len(predictions),
            "benign_count": benign_count,
            "attack_count": attack_count,
            "message": "CSV prediction completed successfully"
        })

    except Exception as e:
        return jsonify({"error": str(e)}), 400


# Download prediction report
@app.route("/download-report")
def download_report():
    report_path = os.path.join(
        REPORT_DIR,
        "prediction_report.csv"
    )

    if not os.path.exists(report_path):
        return "Prediction report not found", 404

    return send_file(
        report_path,
        as_attachment=True,
        download_name="prediction_report.csv"
    )


# Start live monitoring
@app.route("/start-monitor", methods=["POST"])
def start_monitor():
    global sniffer, packet_count

    try:
        if sniffer is not None and sniffer.running:
            return jsonify({
                "status": "Already running",
                "message": "Live monitoring is already active"
            })

        # Use the Wi-Fi adapter identified on this laptop
        wifi_interface = conf.ifaces.dev_from_index(
            WIFI_INTERFACE_INDEX
        )

        if wifi_interface is None:
            return jsonify({
                "error": "Wi-Fi interface not found. Check adapter index."
            }), 400

        with monitor_lock:
            packet_count = 0
            recent_packets.clear()

        sniffer = AsyncSniffer(
            iface=wifi_interface,
            prn=process_packet,
            store=False
        )

        sniffer.start()

        return jsonify({
            "status": "Started",
            "message": "Live network monitoring started"
        })

    except Exception as e:
        return jsonify({"error": str(e)}), 500


# Stop live monitoring
@app.route("/stop-monitor", methods=["POST"])
def stop_monitor():
    global sniffer

    try:
        if sniffer is not None and sniffer.running:
            sniffer.stop()

        return jsonify({
            "status": "Stopped",
            "message": "Live monitoring stopped"
        })

    except Exception as e:
        return jsonify({"error": str(e)}), 500


# Get live packet information
@app.route("/live-data")
def live_data():
    with monitor_lock:
        return jsonify({
            "total_packets": packet_count,
            "packets": list(recent_packets),
            "monitoring": (
                sniffer is not None and sniffer.running
            )
        })


if __name__ == "__main__":
    app.run(debug=True, use_reloader=False)
