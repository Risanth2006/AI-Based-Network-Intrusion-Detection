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
        labels: {
          color: "white",
        },
      },
    },
  },
});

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
      result.innerHTML = '<p class="error">Error: ' + data.error + "</p>";
      return;
    }

    document.getElementById("totalRecords").textContent = data.total_records;

    document.getElementById("benignCount").textContent = data.benign_count;

    document.getElementById("attackCount").textContent = data.attack_count;

    trafficChart.data.datasets[0].data = [data.benign_count, data.attack_count];

    trafficChart.update();

    const benignPercentage = (
      (data.benign_count / data.total_records) *
      100
    ).toFixed(2);

    const attackPercentage = (
      (data.attack_count / data.total_records) *
      100
    ).toFixed(2);

    result.innerHTML = `
            <div class="result-box">
                <h2 class="success">Prediction Completed!</h2>
                <p>Total Records: ${data.total_records}</p>
                <p>BENIGN Records: ${data.benign_count}</p>
                <p>DDoS Attacks: ${data.attack_count}</p>
                <p>BENIGN Percentage: ${benignPercentage}%</p>
                <p>DDoS Attack Percentage: ${attackPercentage}%</p>
                <p class="success">${data.message}</p>
            </div>
        `;
  } catch (error) {
    result.innerHTML =
      '<p class="error">Connection Error: ' + error.message + "</p>";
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

    status.textContent = data.message || data.error;
    status.style.color = response.ok ? "#43e69b" : "#ff7777";
  } catch (error) {
    status.textContent = "Connection Error: " + error.message;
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

    status.textContent = data.message || data.error;
    status.style.color = "#ffcc66";
  } catch (error) {
    status.textContent = "Connection Error: " + error.message;
  }
}

// Refresh live packet details
async function refreshLiveData() {
  try {
    const response = await fetch("/live-data");
    const data = await response.json();

    document.getElementById("packetCount").textContent = data.total_packets;

    document.getElementById("monitorStatus").textContent = data.monitoring
      ? "Monitoring: Active"
      : "Monitoring: Stopped";

    const tableBody = document.getElementById("packetTable");
    tableBody.innerHTML = "";

    if (data.packets.length === 0) {
      tableBody.innerHTML =
        '<tr><td colspan="4">No packets captured yet</td></tr>';
      return;
    }

    data.packets.forEach((packet) => {
      const row = document.createElement("tr");

      [
        packet.source_ip,
        packet.destination_ip,
        packet.protocol,
        packet.packet_size,
      ].forEach((value) => {
        const cell = document.createElement("td");
        cell.textContent = value;
        row.appendChild(cell);
      });

      tableBody.appendChild(row);
    });
  } catch (error) {
    console.error("Live data error:", error);
  }
}

setInterval(refreshLiveData, 2000);
