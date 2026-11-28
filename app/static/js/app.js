
"use strict";

/* ==========================================
   CYBERSHIELD 3.0 — MAIN JAVASCRIPT
========================================== */

let lastFraudReport = null;

const byId = (id) => document.getElementById(id);

/* ---------- SECURITY / UTILITIES ---------- */

function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>"']/g, char => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;"
  })[char]);
}

function showMessage(target, message, type = "") {
  if (!target) return;
  target.className = `result-box ${type}`;
  target.textContent = message;
}

function riskLevel(probability) {
  if (probability >= 70) return "HIGH";
  if (probability >= 30) return "MEDIUM";
  return "LOW";
}

/* ==========================================
   1. PHISHING DETECTION
========================================== */

async function scanNow() {
  const input = byId("scanInput");
  const button = byId("scanButton");
  const result = byId("result");

  if (!input || !button || !result) {
    console.error("Phishing scanner HTML elements are missing.");
    return;
  }

  const url = input.value.trim();

  if (!url) {
    showMessage(result, "Please enter a URL to scan.", "error");
    return;
  }

  button.disabled = true;
  showMessage(result, "Analyzing URL using the phishing detection model...");

  try {
    const response = await fetch("/api/scan", {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        scan_type: "phishing",
        input_value: url
      })
    });

    const data = await response.json();

    if (!response.ok) {
      throw new Error(data.error || "Phishing scan failed.");
    }

    const phishing = data.result === "PHISHING";

    result.className = `result-box ${phishing ? "error" : "success"}`;

    result.innerHTML = `
      <div class="result-title">
        ${phishing
          ? "⚠ PHISHING INDICATORS DETECTED"
          : "✓ MODEL CLASSIFIED AS LEGITIMATE"}
      </div>

      <div class="result-metrics">
        <span>Prediction <b>${escapeHtml(data.result)}</b></span>
        <span>Confidence <b>${Number(data.confidence).toFixed(2)}%</b></span>
        <span>Phishing probability
          <b>${Number(data.phishing_probability).toFixed(2)}%</b>
        </span>
      </div>

      <small>${escapeHtml(data.message)}</small>
    `;

    await refreshDashboard();

  } catch (error) {
    showMessage(result, error.message, "error");
  } finally {
    button.disabled = false;
  }
}

/* ==========================================
   2. CHART GENERATOR
========================================== */

function renderDistributionChart(containerId, items, total) {
  const container = byId(containerId);

  if (!container) {
    console.warn(`Chart container missing: ${containerId}`);
    return;
  }

  if (!items.length || total === 0) {
    container.innerHTML =
      '<p class="empty-state">No chart data available.</p>';
    return;
  }

  const maximum = Math.max(
    ...items.map(item => Number(item.count)),
    1
  );

  container.innerHTML = items.map(item => {
    const count = Number(item.count);
    const width = (count / maximum) * 100;
    const percentage = (count / total) * 100;

    const cssClass = item.label
      .toLowerCase()
      .replace(/\s+/g, "-");

    return `
      <div class="chart-row">

        <div class="chart-label">
          <span>${escapeHtml(item.label)}</span>
          <strong>${count} (${percentage.toFixed(1)}%)</strong>
        </div>

        <div class="chart-track">
          <div
            class="chart-bar ${cssClass}"
            style="width: ${width}%">
          </div>
        </div>

      </div>
    `;
  }).join("");
}

/* ==========================================
   3. FRAUD ANALYSIS RESULTS
========================================== */

function renderFraudResults(data) {
  const results = byId("fraudResults");

  if (!results) return;

  const transactions = Array.isArray(data.transactions)
    ? data.transactions
    : [];

  const total = Number(data.total_transactions) || transactions.length;
  const fraud = Number(data.fraud_detected) || 0;
  const legitimate = Number(data.legitimate_transactions) || 0;

  const high = transactions.filter(
    item => riskLevel(Number(item.fraud_probability)) === "HIGH"
  ).length;

  const medium = transactions.filter(
    item => riskLevel(Number(item.fraud_probability)) === "MEDIUM"
  ).length;

  const low = transactions.filter(
    item => riskLevel(Number(item.fraud_probability)) === "LOW"
  ).length;

  const rows = transactions.map(item => {
    const probability = Number(item.fraud_probability) || 0;
    const risk = riskLevel(probability);
    const prediction = String(item.prediction || "UNKNOWN");
    const isFraud = prediction === "FRAUD";

    return `
      <tr>

        <td>#${escapeHtml(item.transaction_number)}</td>

        <td>
          <span class="result-tag ${isFraud ? "danger" : "safe"}">
            ${escapeHtml(prediction)}
          </span>
        </td>

        <td>
          <div class="probability-cell">
            <span>${probability.toFixed(2)}%</span>

            <div class="meter">
              <i
                class="${risk.toLowerCase()}"
                style="width:${Math.max(0, Math.min(100, probability))}%">
              </i>
            </div>
          </div>
        </td>

        <td>
          <span class="risk-tag ${risk.toLowerCase()}">
            ${risk}
          </span>
        </td>

      </tr>
    `;
  }).join("");

  results.className = "";

  results.innerHTML = `
    <div class="fraud-report">

      <div class="report-title">
        <div>
          <div class="eyebrow">ANALYSIS COMPLETE</div>
          <h3>Transaction Analysis</h3>
        </div>

        <span class="engine-pill">● PROCESSED</span>
      </div>

      <div class="fraud-summary">

        <article>
          <small>TOTAL SCANNED</small>
          <strong>${total}</strong>
        </article>

        <article>
          <small>POTENTIAL FRAUD</small>
          <strong class="danger-text">${fraud}</strong>
        </article>

        <article>
          <small>LEGITIMATE</small>
          <strong>${legitimate}</strong>
        </article>

        <article>
          <small>PREDICTED FRAUD RATE</small>
          <strong>${Number(data.fraud_percentage || 0).toFixed(2)}%</strong>
        </article>

      </div>

      <div class="fraud-charts">

        <section class="chart-panel">
          <h4>Prediction Distribution</h4>
          <div id="transactionChart"></div>
        </section>

        <section class="chart-panel">
          <h4>Risk Distribution</h4>
          <div id="riskChart"></div>
        </section>

      </div>

      <div class="transaction-heading">
        <h4>Transaction-level predictions</h4>
        <span>${total} records analyzed</span>
      </div>

      <div class="history-table-wrap">

        <table>
          <thead>
            <tr>
              <th>TRANSACTION</th>
              <th>PREDICTION</th>
              <th>FRAUD PROBABILITY</th>
              <th>RISK LEVEL</th>
            </tr>
          </thead>

          <tbody>
            ${rows}
          </tbody>
        </table>

      </div>

      <p class="disclaimer">
        ${escapeHtml(data.disclaimer || "Predictions are model-generated and should be reviewed.")}
        Risk bands are illustrative probability bands, not calibrated risk grades.
      </p>

    </div>
  `;

  renderDistributionChart(
    "transactionChart",
    [
      { label: "Fraud", count: fraud },
      { label: "Legitimate", count: legitimate }
    ],
    total
  );

  renderDistributionChart(
    "riskChart",
    [
      { label: "High Risk", count: high },
      { label: "Medium Risk", count: medium },
      { label: "Low Risk", count: low }
    ],
    total
  );
}

/* ==========================================
   4. FRAUD CSV UPLOAD AND ANALYSIS
========================================== */

async function analyzeFraud() {
  const fileInput = byId("fraudFile");
  const button = byId("fraudButton");
  const results = byId("fraudResults");
  const pdfButton = byId("downloadReportButton");
  const csvButton = byId("downloadCSVButton");

  if (!fileInput || !button || !results) return;

  const file = fileInput.files[0];

  if (!file) {
    showMessage(results, "Please select a CSV file first.", "error");
    return;
  }

  if (!file.name.toLowerCase().endsWith(".csv")) {
    showMessage(results, "Please upload a valid CSV file.", "error");
    return;
  }

  const form = new FormData();
  form.append("file", file);

  button.disabled = true;

  if (pdfButton) pdfButton.disabled = true;
  if (csvButton) csvButton.disabled = true;

  lastFraudReport = null;

  results.innerHTML =
    '<div class="loading-line">Analyzing transaction records...</div>';

  try {
    const response = await fetch("/api/fraud/upload", {
      method: "POST",
      body: form
    });

    const data = await response.json();

    if (!response.ok) {
      throw new Error(data.error || "Fraud analysis failed.");
    }

    if (!Array.isArray(data.transactions)) {
      throw new Error("The server returned an invalid transaction report.");
    }

    lastFraudReport = data;

    renderFraudResults(data);

    if (pdfButton) pdfButton.disabled = false;
    if (csvButton) csvButton.disabled = false;

    await refreshDashboard();

  } catch (error) {
    showMessage(results, error.message, "error");
  } finally {
    button.disabled = false;
  }
}

/* ==========================================
   5. CSV EXPORT
========================================== */

function downloadFraudCSV() {
  if (
    !lastFraudReport ||
    !Array.isArray(lastFraudReport.transactions)
  ) {
    alert("Please analyze a transaction CSV first.");
    return;
  }

  const headers = [
    "Transaction Number",
    "Prediction",
    "Fraud Probability",
    "Risk Level"
  ];

  const rows = lastFraudReport.transactions.map(item => {
    const probability = Number(item.fraud_probability) || 0;

    return [
      item.transaction_number,
      item.prediction,
      probability.toFixed(2) + "%",
      riskLevel(probability)
    ];
  });

  const csvContent = [headers, ...rows]
    .map(row => row.map(value => {
      const safeValue = String(value ?? "")
        .replace(/"/g, '""');

      return `"${safeValue}"`;
    }).join(","))
    .join("\r\n");

  const blob = new Blob(
    ["\uFEFF" + csvContent],
    { type: "text/csv;charset=utf-8;" }
  );

  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");

  link.href = url;
  link.download = "CyberShield_Fraud_Analysis.csv";

  document.body.appendChild(link);
  link.click();
  link.remove();

  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/* ==========================================
   6. PDF REPORT EXPORT
========================================== */

async function downloadFraudReport() {
  if (!lastFraudReport) {
    alert("Please analyze a transaction CSV first.");
    return;
  }

  const button = byId("downloadReportButton");

  if (!button) return;

  const originalText = button.textContent;

  button.disabled = true;
  button.textContent = "Generating PDF...";

  try {
    const response = await fetch("/api/fraud/report", {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify(lastFraudReport)
    });

    if (!response.ok) {
      let message = "PDF generation failed.";

      try {
        const error = await response.json();
        message = error.error || message;
      } catch (_) {}

      throw new Error(message);
    }

    const blob = await response.blob();
    const url = URL.createObjectURL(blob);

    const link = document.createElement("a");
    link.href = url;
    link.download = "CyberShield_Security_Report.pdf";

    document.body.appendChild(link);
    link.click();
    link.remove();

    setTimeout(() => URL.revokeObjectURL(url), 1000);

  } catch (error) {
    alert(error.message);
  } finally {
    button.disabled = false;
    button.textContent = originalText;
  }
}

/* ==========================================
   7. DASHBOARD STATISTICS AND HISTORY
========================================== */

async function refreshDashboard() {
  try {
    const [statsResponse, historyResponse] = await Promise.all([
      fetch("/api/statistics"),
      fetch("/api/history")
    ]);

    if (!statsResponse.ok || !historyResponse.ok) {
      throw new Error("Dashboard data could not be loaded.");
    }

    const stats = await statsResponse.json();
    const historyData = await historyResponse.json();

    if (byId("totalScans")) {
      byId("totalScans").textContent = stats.total_scans;
    }

    if (byId("phishingScans")) {
      byId("phishingScans").textContent = stats.phishing_scans;
    }

    if (byId("fraudScans")) {
      byId("fraudScans").textContent = stats.fraud_scans;
    }

    if (byId("threatsDetected")) {
      byId("threatsDetected").textContent = stats.threats_detected;
    }

    const history = Array.isArray(historyData)
      ? historyData
      : historyData.history || [];

    const body = byId("historyBody");

    if (!body) return;

    if (!history.length) {
      body.innerHTML = `
        <tr>
          <td colspan="5" class="empty-state">
            No scans recorded yet.
          </td>
        </tr>
      `;
      return;
    }

    body.innerHTML = history.slice(0, 10).map(item => {
      const result = String(item.result || "");

      const threat =
        ["PHISHING", "FRAUD"].includes(result) ||
        result.toLowerCase().includes("potential fraud");

      const confidence = item.confidence == null
        ? "—"
        : `${Number(item.confidence).toFixed(2)}%`;

      return `
        <tr>
          <td>
            <span class="type-tag">
              ${escapeHtml(item.scan_type)}
            </span>
          </td>

          <td class="truncate">
            ${escapeHtml(item.input_value)}
          </td>

          <td>
            <span class="result-tag ${threat ? "danger" : "safe"}">
              ${escapeHtml(result)}
            </span>
          </td>

          <td>${confidence}</td>

          <td>${escapeHtml(item.scanned_at)}</td>
        </tr>
      `;
    }).join("");

  } catch (error) {
    console.error("Dashboard refresh error:", error);
  }
}

/* ==========================================
   8. CLEAR SCAN HISTORY
========================================== */

async function clearHistory() {
  if (!confirm("Clear all locally stored scan history? This cannot be undone.")) {
    return;
  }

  try {
    const response = await fetch("/api/history/clear", {
      method: "POST"
    });

    const data = await response.json();

    if (!response.ok) {
      throw new Error(data.error || "Could not clear history.");
    }

    await refreshDashboard();

  } catch (error) {
    alert(error.message);
  }
}

/* ==========================================
   9. INITIALIZE APPLICATION
========================================== */

document.addEventListener("DOMContentLoaded", () => {

  const today = byId("today");

  if (today) {
    today.textContent = new Date().toLocaleDateString(
      undefined,
      {
        day: "2-digit",
        month: "short",
        year: "numeric"
      }
    );
  }

  const fraudFile = byId("fraudFile");

  if (fraudFile) {
    fraudFile.addEventListener("change", event => {

      const selectedFile = event.target.files[0];
      const fileName = byId("fileName");

      if (fileName) {
        fileName.textContent = selectedFile
          ? selectedFile.name
          : "Expected features: Time, V1–V28, Amount";
      }

      lastFraudReport = null;

      if (byId("downloadReportButton")) {
        byId("downloadReportButton").disabled = true;
      }

      if (byId("downloadCSVButton")) {
        byId("downloadCSVButton").disabled = true;
      }
    });
  }

  refreshDashboard();
});

/* ==========================================
   10. GLOBAL FUNCTIONS FOR HTML BUTTONS
========================================== */

window.scanNow = scanNow;
window.analyzeFraud = analyzeFraud;
window.downloadFraudCSV = downloadFraudCSV;
window.downloadFraudReport = downloadFraudReport;
window.refreshDashboard = refreshDashboard;
window.clearHistory = clearHistory;

console.log("CyberShield 3.0 JavaScript loaded successfully.");

async function loadExplainability() {
    const container = document.getElementById("explainabilityResults");
    const button = document.getElementById("loadExplainabilityButton");

    if (!container || !button) return;

    button.disabled = true;
    button.textContent = "Loading insights...";

    try {
        const response = await fetch("/api/fraud/explainability");
        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.error || "Unable to load model insights.");
        }

        const maxValue = Math.max(
            ...data.features.map(item => Math.abs(item.coefficient)),
            0.01
        );

        container.innerHTML = `
            <div class="explainability-list">
                ${data.features.map(item => {
                    const width =
                        Math.abs(item.coefficient) / maxValue * 100;

                    const direction = item.direction === "fraud"
                        ? "fraud-influence"
                        : "legitimate-influence";

                    return `
                        <div class="explainability-item">
                            <div class="explainability-label">
                                <strong>${item.feature}</strong>
                                <span>${item.coefficient.toFixed(3)}</span>
                            </div>
                            <div class="explainability-track">
                                <div class="explainability-bar ${direction}"
                                     style="width:${width}%"></div>
                            </div>
                            <small>
                                ${item.direction === "fraud"
                                    ? "Pushes model towards fraud"
                                    : "Pushes model towards legitimate"}
                            </small>
                        </div>
                    `;
                }).join("")}
            </div>
            <p class="explainability-note">${data.disclaimer}</p>
        `;

        button.textContent = "Insights loaded ✓";

    } catch (error) {
        container.textContent = error.message;
        button.textContent = "Retry insights ↻";
    } finally {
        button.disabled = false;
    }
}

window.loadExplainability = loadExplainability;

