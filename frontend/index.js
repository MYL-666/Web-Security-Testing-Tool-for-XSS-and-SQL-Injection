async function loadReport() {
  try {
    const response = await fetch("../results/report.json");
    if (!response.ok) {
      throw new Error("Failed to load report.json");
    }

    const reportData = await response.json();

    // renderSummary(reportData);
    renderTable(reportData);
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
    let row = document.createElement("tr");

    row.innerHTML = `
        <td>${finding.type}</td>
        <td>
            <span class='severity ${finding.severity}'>${finding.severity}</span>
        </td>
        <td>${finding.target}</td>
        <td>${finding.payload}</td>
        <td>${finding.evidence}</td>
    `;
    tableBody.appendChild(row);
  });
};

loadReport();
