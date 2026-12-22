import time
from math import isfinite

# Active network flows
flows = {}

FLOW_TIMEOUT = 120
MAX_ACTIVE_FLOWS = 10000


def extract_flow(packet_info):

    source = packet_info["source_ip"]
    destination = packet_info["destination_ip"]
    protocol = packet_info["protocol"]

    source_port = int(packet_info.get("source_port", 0))
    destination_port = int(packet_info.get("destination_port", 0))

    packet_size = int(packet_info["packet_size"])
    timestamp = float(packet_info["timestamp"])
    local_ip = packet_info.get("local_ip")

    if packet_size < 0 or not isfinite(timestamp):
        raise ValueError("Invalid packet size or timestamp")

    if not 0 <= source_port <= 65535:
        raise ValueError("Invalid source port")

    if not 0 <= destination_port <= 65535:
        raise ValueError("Invalid destination port")

    # Identify laptop traffic direction
    if source == local_ip:
        direction = "OUTGOING"
    elif destination == local_ip:
        direction = "INCOMING"
    else:
        direction = "UNKNOWN"

    # Bidirectional 5-tuple flow identification
    source_endpoint = (source, source_port)
    destination_endpoint = (destination, destination_port)

    endpoints = sorted([
        source_endpoint,
        destination_endpoint
    ])

    flow_key = (
        endpoints[0],
        endpoints[1],
        protocol
    )

    current_time = time.monotonic()

    # Remove expired flows
    expired_flows = [
        key for key, flow in flows.items()
        if current_time - flow["last_seen"] > FLOW_TIMEOUT
    ]

    for key in expired_flows:
        del flows[key]

    # Prevent unlimited memory growth
    if flow_key not in flows and len(flows) >= MAX_ACTIVE_FLOWS:
        oldest_key = min(
            flows,
            key=lambda key: flows[key]["last_seen"]
        )
        del flows[oldest_key]

    # Create new flow
    if flow_key not in flows:

        flows[flow_key] = {
            "forward_endpoint": source_endpoint,
            "first_seen": timestamp,
            "last_seen": current_time,
            "last_packet_time": timestamp,
            "total_packets": 0,
            "total_bytes": 0,
            "forward_packets": 0,
            "backward_packets": 0,
            "forward_bytes": 0,
            "packet_length_sum": 0
        }

    flow = flows[flow_key]

    # Forward and backward packet identification
    if source_endpoint == flow["forward_endpoint"]:
        flow["forward_packets"] += 1
        flow["forward_bytes"] += packet_size
    else:
        flow["backward_packets"] += 1

    # Update statistics
    flow["total_packets"] += 1
    flow["total_bytes"] += packet_size
    flow["packet_length_sum"] += packet_size

    flow["last_seen"] = current_time

    flow["first_seen"] = min(
        flow["first_seen"],
        timestamp
    )

    flow["last_packet_time"] = max(
        flow["last_packet_time"],
        timestamp
    )

    # Calculate flow duration
    flow_duration = max(
        0.0,
        flow["last_packet_time"] - flow["first_seen"]
    )

    average_packet_size = (
        flow["packet_length_sum"] / flow["total_packets"]
    )

    return {
        "source_ip": source,
        "destination_ip": destination,
        "source_port": source_port,
        "destination_port": destination_port,
        "protocol": protocol,
        "direction": direction,

        "total_packets": flow["total_packets"],
        "total_bytes": flow["total_bytes"],

        "forward_packets": flow["forward_packets"],
        "backward_packets": flow["backward_packets"],

        "flow_duration": flow_duration,
        "average_packet_size": average_packet_size,

        # Existing ML model feature names
        "Total Fwd Packets": flow["forward_packets"],
        "Total Length of Fwd Packets": flow["forward_bytes"],
        "Flow Duration": flow_duration * 1_000_000,
        "Packet Length Mean": average_packet_size,

        "last_seen": current_time
    }