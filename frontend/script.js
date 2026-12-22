const chartCanvas = document.getElementById("trafficChart");

const trafficChart = new Chart(chartCanvas, {
  type: "doughnut",
  data: {
    labels: ["BENIGN", "DDoS Attack"],
    datasets: [
      {
        data: [0, 0],
        backgroundColor: ["#19d4a5", "#ff4560"],
        borderWidth: 2,
      },
    ],
  },
  options: {
    responsive: true,
    plugins: {
      legend: {
        position: "bottom",
        labels: { color: "white" },
      },
    },
  },
});

// Store already notified DDoS flows
const notifiedFlows = new Set(
  JSON.parse(sessionStorage.getItem("notifiedFlows") || "[]"),
);

// Request browser notification permission
async function requestNotificationPermission() {
  const status = document.getElementById("notificationStatus");

  if ("Notification" in window && Notification.permission === "granted") {
    status.textContent = "Browser notifications enabled successfully!";
  }

  if (!("Notification" in window)) {
    status.textContent = "Browser notifications are not supported.";
    return;
  }

  try {
    const permission = await Notification.requestPermission();

    if (permission === "granted") {
      status.textContent = "Browser notifications enabled successfully!";
    new Notification("DDoS Attack Alert", {
        body: "DDoS alert notifications are enabled.",
      });
    } else {
      status.textContent = "Notification permission was not granted.";
    }
  } catch (error) {
    status.textContent = "Notification permission error.";
    console.error(error);
  }
}

let alertSoundEnabled = true;
let alertAudioContext = null;

// Toggle DDoS alert sound ON/OFF
async function toggleAlertSound() {
  alertSoundEnabled = !alertSoundEnabled;

  const button = document.getElementById("soundToggleButton");

  if (alertSoundEnabled) {
    button.textContent = "Alert Sound: ON";

    try {
      if (alertAudioContext?.state === "suspended") {
        await alertAudioContext.resume();
      }

      await playDDoSAlertSound();
    } catch (error) {
      console.error("Audio unlock error:", error);
    }
  } else {
    button.textContent = "Alert Sound: OFF";
  }
}

// Play DDoS alert sound
async function playDDoSAlertSound() {
  if (!alertSoundEnabled) return;

  try {
    if (!alertAudioContext) {
      alertAudioContext = new (
        window.AudioContext || window.webkitAudioContext
      )();
    }

    if (alertAudioContext.state === "suspended") {
      await alertAudioContext.resume();
    }

    const oscillator = alertAudioContext.createOscillator();
    const gainNode = alertAudioContext.createGain();

    oscillator.connect(gainNode);
    gainNode.connect(alertAudioContext.destination);

    oscillator.type = "sine";
    oscillator.frequency.value = 880;
    gainNode.gain.value = 0.2;

    oscillator.start();
    oscillator.stop(alertAudioContext.currentTime + 0.5);
  } catch (error) {
    console.error("Audio playback error:", error);
  }
}

// Show DDoS notification
async function showDDoSNotification(flow) {
  const sourceIP = flow.source_ip || "Unknown";
  const destinationIP = flow.destination_ip || "Unknown";

  await playDDoSAlertSound();

  const ddosAlert = document.getElementById("ddosAlert");

  if (ddosAlert) {
    ddosAlert.style.display = "block";
    ddosAlert.textContent = `DDoS Alert! Suspicious traffic detected: ${sourceIP} -> ${destinationIP}`;
  }

  if ("Notification" in window && Notification.permission === "granted") {
    new Notification("DDoS Attack Alert", {
      body: `Source: ${sourceIP}\nDestination: ${destinationIP}`,
    });
  }

  console.log("DDoS Alert:", sourceIP, "->", destinationIP);
}

// Upload CSV dataset
async function uploadDataset() {
  const file = document.getElementById("dataset").files[0];
  const result = document.getElementById("result");
  const button = document.getElementById("uploadButton");

  if (!file) {
    alert("Please select a CSV file!");
    return;
  }

  const formData = new FormData();
  formData.append("file", file);

  result.innerHTML = "Analyzing dataset... Please wait.";
  button.disabled = true;

  try {
    const response = await fetch("/predict", {
      method: "POST",
      body: formData,
    });

    const data = await response.json();

    if (!response.ok) {
      result.textContent = "Error: " + (data.error || "Prediction failed");
      return;
    }

    document.getElementById("totalRecords").textContent = data.total_records;

    document.getElementById("benignCount").textContent = data.benign_count;

    document.getElementById("attackCount").textContent = data.attack_count;

    trafficChart.data.datasets[0].data = [data.benign_count, data.attack_count];

    trafficChart.update();

    const benignPercentage = data.total_records
      ? ((data.benign_count / data.total_records) * 100).toFixed(2)
      : "0.00";

    const attackPercentage = data.total_records
      ? ((data.attack_count / data.total_records) * 100).toFixed(2)
      : "0.00";

    result.innerHTML = `
      <div class="result-box">
        <h2 class="success">Prediction Completed!</h2>
        <p>Total Records: ${data.total_records}</p>
        <p>BENIGN Records: ${data.benign_count}</p>
        <p>DDoS Attacks: ${data.attack_count}</p>
        <p>BENIGN Percentage: ${benignPercentage}%</p>
        <p>DDoS Attack Percentage: ${attackPercentage}%</p>
        <p class="success">${data.message || ""}</p>
      </div>
    `;
  } catch (error) {
    result.textContent = "Connection Error: " + error.message;
  } finally {
    button.disabled = false;
  }
}

// Start live monitoring
async function startMonitoring() {
  const status = document.getElementById("monitorStatus");

  try {
    const response = await fetch("/start-monitor", {
      method: "POST",
    });

    const data = await response.json();

    status.textContent = data.message || data.error || "Monitoring started";
    status.style.color = response.ok ? "#43e69b" : "#ff7777";

    if (!response.ok) {
      console.error("Monitoring error:", data);
    }
  } catch (error) {
    status.textContent = "Connection Error: " + error.message;
    status.style.color = "#ff7777";
  }
}

// Stop live monitoring
async function stopMonitoring() {
  const status = document.getElementById("monitorStatus");

  try {
    const response = await fetch("/stop-monitor", {
      method: "POST",
    });

    const data = await response.json();

    status.textContent = data.message || data.error || "Monitoring stopped";
    status.style.color = response.ok ? "#ffcc66" : "#ff7777";

    const ddosAlert = document.getElementById("ddosAlert");

    if (ddosAlert) {
      ddosAlert.style.display = "none";
    }
  } catch (error) {
    status.textContent = "Connection Error: " + error.message;
  }
}

// Refresh live packet and flow details
async function refreshLiveData() {
  try {
    const response = await fetch("/live-data");

    if (!response.ok) {
      throw new Error("Unable to load live data");
    }

    const data = await response.json();

    document.getElementById("packetCount").textContent =
      data.total_packets ?? 0;

    document.getElementById("monitorStatus").textContent = data.monitoring
      ? "Monitoring: Active"
      : "Monitoring: Stopped";

    // Recent packet table
    const tableBody = document.getElementById("packetTable");
    tableBody.innerHTML = "";

    const packets = data.packets || [];

    if (packets.length === 0) {
      tableBody.innerHTML =
        '<tr><td colspan="6">No packets captured yet</td></tr>';
    } else {
      packets.forEach((packet) => {
        const row = document.createElement("tr");

        [
  packet.source_ip,
  packet.destination_ip,
  packet.source_port,
  packet.destination_port,
  packet.protocol,
  packet.packet_size,
        ].forEach((value) => {
          const cell = document.createElement("td");
          cell.textContent = value ?? "-";
          row.appendChild(cell);
        });

        tableBody.appendChild(row);
      });
    }

    // Live prediction counts
    const flows = data.flows || [];

    const benignCount = flows.filter(
      (flow) => flow.prediction === "BENIGN",
    ).length;

    const attackCount = flows.filter(
      (flow) => flow.prediction === "DDoS",
    ).length;

    document.getElementById("liveBenignCount").textContent = benignCount;

    document.getElementById("liveAttackCount").textContent = attackCount;

    // DDoS notification
    const ddosAlert = document.getElementById("ddosAlert");

    if (ddosAlert) {
      ddosAlert.style.display = attackCount > 0 ? "block" : "none";
    }

    flows.forEach((flow) => {
      if (flow.prediction === "DDoS") {
        console.log("DDoS detected:", flow.source_ip, flow.destination_ip);
        const flowKey = `${flow.source_ip}-${flow.destination_ip}-${flow.protocol}`;

        if (!notifiedFlows.has(flowKey)) {
          notifiedFlows.add(flowKey);

          sessionStorage.setItem(
            "notifiedFlows",
            JSON.stringify([...notifiedFlows]),
          );

          console.log("Playing DDoS alert sound...");
          showDDoSNotification(flow).catch((error) => {
            console.error("DDoS sound error:", error);
          });
        }
      }
    });

    // Live network flow table
    const flowTableBody = document.getElementById("flowTable");
    flowTableBody.innerHTML = "";

    if (flows.length === 0) {
      flowTableBody.innerHTML =
        '<tr><td colspan="8">No flows detected yet</td></tr>';
    } else {
      flows.forEach((flow) => {
        const row = document.createElement("tr");

        [
           flow.source_ip,
  flow.destination_ip,
  flow.source_port,
  flow.destination_port,
  flow.protocol,
  flow.total_packets,
  flow.total_bytes,
  flow.prediction || "Pending",
        ].forEach((value) => {
          const cell = document.createElement("td");
          cell.textContent = value ?? "-";

          if (value === "BENIGN") {
            cell.style.color = "#19d4a5";
            cell.style.fontWeight = "bold";
          }

          if (value === "DDoS" || value === "DDoS Attack") {
            cell.style.color = "#ff4560";
            cell.style.fontWeight = "bold";
          }

          row.appendChild(cell);
        });

        flowTableBody.appendChild(row);
      });
    }
  } catch (error) {
    document.getElementById("monitorStatus").textContent =
      "Connection Error: " + error.message;

    console.error("Live data error:", error);
  }
}

// Load permanent prediction alert history
async function loadAlertHistory() {
  try {
    const response = await fetch("/alert-history");

    if (!response.ok) {
      throw new Error("Unable to load alert history");
    }

    const data = await response.json();

    const alertTable = document.getElementById("alertHistoryTable");
    alertTable.innerHTML = "";

    if (!data.alerts || data.alerts.length === 0) {
      alertTable.innerHTML =
        '<tr><td colspan="5">No alerts recorded yet</td></tr>';
      return;
    }

    data.alerts
      .slice()
      .reverse()
      .forEach((alert) => {
        const row = document.createElement("tr");

        [
          alert.date_time,
          alert.source_ip,
          alert.destination_ip,
          alert.protocol,
          alert.prediction,
        ].forEach((value) => {
          const cell = document.createElement("td");
          cell.textContent = value ?? "-";
          row.appendChild(cell);
        });

        alertTable.appendChild(row);
      });
  } catch (error) {
    console.error("Alert history error:", error);
  }
}

// Check notification permission on page load
if ("Notification" in window) {
  const status = document.getElementById("notificationStatus");

  if (Notification.permission === "granted") {
    status.textContent = "Browser notifications enabled successfully!";
  } else {
    status.textContent = "Browser notifications are not enabled.";
  }
}

// Initial loading
loadAlertHistory();
refreshLiveData();

// Automatic refresh every 2 seconds
setInterval(loadAlertHistory, 2000);
setInterval(refreshLiveData, 2000);


