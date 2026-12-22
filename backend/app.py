import importlib
import subprocess
import sys

try:
    flask_module = importlib.import_module("flask")
except ModuleNotFoundError:
    subprocess.check_call([sys.executable, "-m", "pip", "install", "Flask"])
    flask_module = importlib.import_module("flask")

Flask = flask_module.Flask
request = flask_module.request
jsonify = flask_module.jsonify
send_from_directory = flask_module.send_from_directory
send_file = flask_module.send_file

import os
import json
import io
from datetime import datetime
from zoneinfo import ZoneInfo
import joblib
import csv
import numpy as np
import pandas as pd
import threading
from collections import deque

try:
    scapy_module = importlib.import_module("scapy.all")
except ModuleNotFoundError:
    subprocess.check_call([sys.executable, "-m", "pip", "install", "scapy"])
    scapy_module = importlib.import_module("scapy.all")

AsyncSniffer = scapy_module.AsyncSniffer
conf = scapy_module.conf
IP = scapy_module.IP
IPv6 = scapy_module.IPv6
TCP = scapy_module.TCP
UDP = scapy_module.UDP
ICMP = scapy_module.ICMP

flow_features_module_name = (
    f"{__package__}.flow_features" if __package__ else "flow_features"
)

try:
    flow_features_module = importlib.import_module(flow_features_module_name)
except ModuleNotFoundError:
    flow_features_module = importlib.import_module("backend.flow_features")

extract_flow = flow_features_module.extract_flow

app = Flask(__name__)

# Project folders
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FRONTEND_DIR = os.path.join(BASE_DIR, "frontend")
BACKEND_DIR = os.path.join(BASE_DIR, "backend")
REPORT_DIR = os.path.join(BASE_DIR, "reports")

# Permanent alert history storage
ALERT_HISTORY_FILE = os.path.join(
    REPORT_DIR,
    "alert_history.json"
)

os.makedirs(REPORT_DIR, exist_ok=True)

if not os.path.exists(ALERT_HISTORY_FILE):
    with open(ALERT_HISTORY_FILE, "w") as file:
        json.dump([], file)


# Load original CSV prediction model
model = joblib.load(os.path.join(BACKEND_DIR, "intrusion_model.pkl"))
feature_names = joblib.load(os.path.join(BACKEND_DIR, "feature_names.pkl"))

# Load live network prediction model
live_model = joblib.load(os.path.join(BACKEND_DIR, "live_intrusion_model.pkl"))
print("MODEL CLASSES:", live_model.classes_)
live_feature_names = joblib.load(os.path.join(BACKEND_DIR, "live_feature_names.pkl"))

# Live monitoring settings
WIFI_INTERFACE_NAME = "Wi-Fi"
LOCAL_IP = "10.24.191.8"
packet_count = 0
recent_packets = deque(maxlen=50)
recent_flows = deque(maxlen=50)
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

# Extract source and destination ports
def get_packet_ports(packet):
    if packet.haslayer(TCP):
        return {
            "source_port": int(packet[TCP].sport),
            "destination_port": int(packet[TCP].dport)
        }
    elif packet.haslayer(UDP):
        return {
            "source_port": int(packet[UDP].sport),
            "destination_port": int(packet[UDP].dport)
        }
    return {"source_port": 0, "destination_port": 0}


# Save DDoS prediction to permanent history
def save_alert(flow_info):
    try:
        with open(ALERT_HISTORY_FILE, "r") as file:
            alerts = json.load(file)

        alert = {
            "date_time": datetime.now(ZoneInfo("Asia/Kolkata")).strftime("%Y-%m-%d %H:%M:%S"),
            "source_ip": flow_info["source_ip"],
            "destination_ip": flow_info["destination_ip"],
            "protocol": flow_info["protocol"],
            "prediction": flow_info["prediction"]
        }

        alerts.append(alert)

        with open(ALERT_HISTORY_FILE, "w") as file:
            json.dump(alerts, file, indent=4)

    except Exception as e:
        print("Alert history error:", e)

# Process captured packets
def process_packet(packet):
    print("PACKET CALLBACK:", packet.summary())
    global packet_count

    if packet.haslayer(IP) or packet.haslayer(IPv6):
        ip_layer = packet[IP] if packet.haslayer(IP) else packet[IPv6]
        ports = get_packet_ports(packet)

        packet_info = {
            "source_ip": ip_layer.src,
            "destination_ip": ip_layer.dst,
            "protocol": get_protocol(packet),
            **ports,
            "packet_size": len(ip_layer),
            "timestamp": float(packet.time),
            "local_ip": LOCAL_IP,
        }

        with monitor_lock:
            packet_count += 1
            recent_packets.appendleft(packet_info)
            flow_info = extract_flow(packet_info)
            prediction_input = pd.DataFrame(
                [[flow_info[name] for name in live_feature_names]],
                columns=live_feature_names,
                dtype=float,
            )

            prediction = live_model.predict(prediction_input)[0]
            print("LIVE MODEL PREDICTION:", prediction)
            flow_info["prediction"] = str(prediction)
            is_new_flow = True

            for old_flow in list(recent_flows):
                if (
                    old_flow["source_ip"] == flow_info["source_ip"]
                    and old_flow["destination_ip"] == flow_info["destination_ip"]
                    and old_flow["protocol"] == flow_info["protocol"]
                ):
                    is_new_flow = False
                    recent_flows.remove(old_flow)
                    break

            if flow_info["prediction"] == "DDoS" and is_new_flow:
                save_alert(flow_info)

            recent_flows.appendleft(flow_info)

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

        text_file = io.TextIOWrapper(
            file.stream,
            encoding="utf-8-sig",
            newline=""
        )

        reader = csv.DictReader(text_file)
        columns = reader.fieldnames

        if not columns:
            return jsonify({"error": "CSV file is empty"}), 400

        rows = list(reader)[:5000]

        if not rows:
            return jsonify({"error": "CSV contains no data rows"}), 400

        if "Label" in columns:
            columns.remove("Label")

        missing = [col for col in feature_names if col not in columns]

        if missing:
            return jsonify({
                "error": "CSV columns do not match the training dataset",
                "missing_columns": missing[:10]
            }), 400

        X = []

        for row in rows:
            values = []

            for col in feature_names:
                try:
                    value = float(row[col])
                    if not np.isfinite(value):
                        value = np.nan
                except (ValueError, TypeError):
                    value = np.nan

                values.append(value)

            X.append(values)

        X = np.array(X, dtype=float)

        for i in range(X.shape[1]):
            column = X[:, i]
            valid = column[~np.isnan(column)]

            median = np.median(valid) if len(valid) else 0
            column[np.isnan(column)] = median

        X = np.clip(X, -1e30, 1e30)

        predictions = model.predict(X)

        attack_count = int(np.sum(predictions == 1))
        benign_count = int(np.sum(predictions == 0))

        report_columns = columns + ["Prediction"]

        report_path = os.path.join(
            REPORT_DIR,
            "prediction_report.csv"
        )

        with open(report_path, "w", newline="", encoding="utf-8") as output:
            writer = csv.DictWriter(output, fieldnames=report_columns)
            writer.writeheader()

            for row, prediction in zip(rows, predictions):
                report_row = {
                    col: row.get(col, "")
                    for col in columns
                }

                report_row["Prediction"] = (
                    "DDoS Attack" if prediction == 1 else "BENIGN"
                )

                writer.writerow(report_row)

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
        wifi_interface = conf.ifaces.dev_from_name("Wi-Fi")

        if wifi_interface is None:
            return jsonify({
                "error": "Wi-Fi interface not found"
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

# Get permanent prediction alert history
@app.route("/alert-history")
def alert_history():
    try:
        with open(ALERT_HISTORY_FILE, "r") as file:
            alerts = json.load(file)

        return jsonify({"alerts": alerts})

    except Exception as e:
        return jsonify({"error": str(e)}), 500

# Download prediction alert history as CSV
@app.route("/download-alert-history")
def download_alert_history():
    try:
        with open(ALERT_HISTORY_FILE, "r") as file:
            alerts = json.load(file)

        columns = ["timestamp", "source_ip", "destination_ip",
                   "protocol", "prediction"]

        output = io.StringIO()

        writer = csv.DictWriter(output, fieldnames=columns)
        writer.writeheader()

        for alert in alerts:
            writer.writerow({
                "timestamp": alert.get("date_time") or alert.get("timestamp", ""),
                "source_ip": alert.get("source_ip", ""),
                "destination_ip": alert.get("destination_ip", ""),
                "protocol": alert.get("protocol", ""),
                "prediction": alert.get("prediction", "")
            })

        csv_data = output.getvalue()

        return send_file(
            io.BytesIO(csv_data.encode("utf-8")),
            mimetype="text/csv",
            as_attachment=True,
            download_name="prediction_alert_history.csv"
        )

    except Exception as e:
        return jsonify({"error": str(e)}), 500

    # Safe local DDoS notification test
@app.route("/test-ddos-alert", methods=["POST"])
def test_ddos_alert():

    # Allow testing only from this computer
    if request.remote_addr not in ("127.0.0.1", "::1"):
        return jsonify({"error": "Local testing only"}), 403

    test_flow = {
        "source_ip": "192.0.2.10",
        "destination_ip": "192.0.2.20",
        "protocol": "TCP",
        "prediction": "DDoS"
    }

    with monitor_lock:
        recent_flows.appendleft(test_flow)

    save_alert(test_flow)

    print("TEST DDoS ALERT GENERATED")

    return jsonify({
        "status": "Success",
        "message": "Test DDoS alert generated successfully",
        "prediction": "DDoS"
    })
 
# Get live packet information
@app.route("/live-data")
def live_data():
    with monitor_lock:
        return jsonify({
            "total_packets": packet_count,
            "packets": list(recent_packets),
            "flows": list(recent_flows),
            "monitoring": (
                sniffer is not None and sniffer.running
            )
        })

if __name__ == "__main__":
    app.run(debug=True, use_reloader=False)




