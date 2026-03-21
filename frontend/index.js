async function loadReport() {
  try {
    const response = await fetch("../results/report.json");
    if (!response.ok) {
      throw new Error("Failed to load report.json");
    }

    const reportData = await response.json();

    // renderSummary(reportData);
    renderTable(reportData);
    renderSummary(reportData);
    // renderRawJson(reportData);
  } catch (error) {
    console.error(error);
    document.getElementById("rawJson").textContent =
      "Error loading report.json";
  }
}

renderTable = (report) => {
  const tableBody = document.getElementById("resultsTable");
  tableBody.innerHTML = "";
  if (!report.Findings || report.Findings.length == 0) {
    tableBody.innerHTML = `
        <tr>
            <td colspan='5' class='empty_row'>No vulnerabilities detected. </td>
    `;
    return;
  }

  report.Findings.forEach((finding) => {
    const row = document.createElement("tr");

    const typeCell = document.createElement("td");
    typeCell.textContent = finding.type;

    const severityCell = document.createElement("td");
    const severitySpan = document.createElement("span");
    severitySpan.className = `severity ${finding.severity}`;
    severitySpan.textContent = finding.severity;
    severityCell.appendChild(severitySpan);

    const targetCell = document.createElement("td");
    targetCell.textContent = finding.target;

    const payloadCell = document.createElement("td");
    finding.payloads.forEach((payload) => {
      const item = document.createElement("div");
      item.className = "payload-item";
      item.textContent = payload;
      payloadCell.appendChild(item);
    });

    const evidenceCell = document.createElement("td");
    evidenceCell.textContent = finding.evidence;

    row.appendChild(typeCell);
    row.appendChild(severityCell);
    row.appendChild(targetCell);
    row.appendChild(payloadCell);
    row.appendChild(evidenceCell);

    tableBody.appendChild(row);
  });
};

const renderSummary = (report) => {
  const s = report.Summary;

  document.getElementById("summary").innerHTML = `
    <div class="summary-card">
      <div>Total Issues: ${s["Total issues found"]}</div>
      <div>Top Type: ${s["Most frequent vulnerability type"]}</div>
      <div>Top Severity: ${s["Most frequent severity"]}</div>
    </div>
  `;
};

loadReport();
