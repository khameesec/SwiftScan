// ── API Wrapper ────────────────────────────────────────────────────────────

const API_BASE = 'http://127.0.0.1:5000/api';

const api = {
    async startScan(url, modules) {
        const response = await fetch(`${API_BASE}/scan`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ url, modules, terms_agreed: true })
        });
        if (!response.ok) {
            const err = await response.json();
            throw new Error(err.error || 'Failed to start scan');
        }
        return response.json();
    },

    async stopScan(scanId) {
        const response = await fetch(`${API_BASE}/scan/${scanId}/stop`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' }
        });
        if (!response.ok) {
            const err = await response.json();
            throw new Error(err.error || 'Failed to stop scan');
        }
        return response.json();
    },

    async getScanStatus(scanId) {
        const response = await fetch(`${API_BASE}/scan/${scanId}`);
        if (!response.ok) {
            throw new Error('Scan not found');
        }
        return response.json();
    },

    async listScans() {
        const response = await fetch(`${API_BASE}/scans`);
        if (!response.ok) {
            throw new Error('Failed to fetch scans');
        }
        return response.json();
    },

    async downloadReport(scanId) {
        window.location.href = `${API_BASE}/scan/${scanId}/report`;
    }
};

// ── State Management ────────────────────────────────────────────────────────

let currentScan = null;
let pollingInterval = null;
let lastLogCount = 0;

// ── UI Helpers ──────────────────────────────────────────────────────────────

function showToast(message, type = 'success') {
    const container = document.getElementById('toastContainer');
    const toast = document.createElement('div');
    toast.className = `toast ${type}`;
    toast.textContent = message;
    container.appendChild(toast);
    setTimeout(() => toast.remove(), 4000);
}

function formatUrl(url) {
    try {
        const u = new URL(url);
        return u.hostname;
    } catch {
        return url;
    }
}

function getSeverityColor(severity) {
    const map = {
        'Critical': 'critical',
        'High': 'high',
        'Medium': 'medium',
        'Low': 'low',
        'Info': 'info'
    };
    return map[severity] || 'info';
}

// ── Form Handling ───────────────────────────────────────────────────────────

document.getElementById('scanForm').addEventListener('submit', async (e) => {
    e.preventDefault();

    const url = document.getElementById('urlInput').value.trim();
    const urlError = document.getElementById('urlError');
    const termsCheckbox = document.getElementById('termsCheckbox');
    const termsError = document.getElementById('termsError');

    urlError.textContent = '';
    termsError.textContent = '';

    // Validate URL
    try {
        new URL(url);
    } catch {
        urlError.textContent = 'Invalid URL. Must start with http:// or https://';
        return;
    }

    // Validate terms
    if (!termsCheckbox.checked) {
        termsError.textContent = 'You must agree to the terms';
        return;
    }

    // Get selected modules
    const modules = Array.from(
        document.querySelectorAll('input[name="modules"]:checked')
    ).map(cb => cb.value);

    if (modules.length === 0) {
        showToast('Select at least one module', 'error');
        return;
    }

    // Disable form
    document.getElementById('scanButton').disabled = true;

    try {
        const result = await api.startScan(url, modules);
        currentScan = {
            id: result.scan_id,
            url: url,
            startTime: new Date(),
            lastLogCount: 0
        };

        showToast('Scan started!', 'success');
        displayResults();
        startPolling();
        loadScanHistory();
    } catch (error) {
        showToast(error.message, 'error');
        document.getElementById('scanButton').disabled = false;
    }
});

// ── Results Display ─────────────────────────────────────────────────────────

function displayResults() {
    const section = document.getElementById('resultsSection');
    section.style.display = 'block';
    document.getElementById('scanUrl').textContent = currentScan.url;
    document.getElementById('scanId').textContent = currentScan.id;
    document.getElementById('stopScanBtn').style.display = 'inline-block';
}

function stopPolling() {
    if (pollingInterval) {
        clearInterval(pollingInterval);
        pollingInterval = null;
    }
}

function startPolling() {
    stopPolling();
    updateScanStatus();
    pollingInterval = setInterval(updateScanStatus, 2000);
}

async function updateScanStatus() {
    try {
        const scan = await api.getScanStatus(currentScan.id);

        // Update status badge
        const statusEl = document.getElementById('scanStatus');
        statusEl.textContent = scan.status.charAt(0).toUpperCase() + scan.status.slice(1);
        statusEl.className = `status-badge status-${scan.status}`;

        // Update current module
        const moduleEl = document.getElementById('currentModule');
        moduleEl.textContent = scan.current_module || '—';

        // Update log (stream new lines)
        const logEl = document.getElementById('scanLog');
        if (scan.log && scan.log.length > currentScan.lastLogCount) {
            const newLines = scan.log.slice(currentScan.lastLogCount);
            newLines.forEach(line => {
                const p = document.createElement('p');
                p.className = 'log-line';
                p.textContent = line;
                logEl.appendChild(p);
            });
            logEl.scrollTop = logEl.scrollHeight;
            currentScan.lastLogCount = scan.log.length;
        }

        // When complete, display findings
        if (scan.status === 'complete') {
            stopPolling();
            displayFindings(scan.findings);
            document.getElementById('downloadReportBtn').style.display = 'inline-block';
            document.getElementById('stopScanBtn').style.display = 'none';
            document.getElementById('scanButton').disabled = false;
        }
    } catch (error) {
        console.error('Poll error:', error);
        if (error.message === 'Scan not found') {
            stopPolling();
            document.getElementById('stopScanBtn').style.display = 'none';
        }
    }
}

function displayFindings(findings) {
    const findingsSection = document.getElementById('findingsSection');
    const findingsList = document.getElementById('findingsList');
    const summarySection = document.getElementById('findingsSummary');
    const summaryEl = document.getElementById('severitySummary');

    if (!findings || findings.length === 0) {
        findingsSection.style.display = 'none';
        summarySection.style.display = 'none';
        showToast('Scan complete. No vulnerabilities found!', 'success');
        return;
    }

    // Sort by severity
    const severityOrder = { 'Critical': 0, 'High': 1, 'Medium': 2, 'Low': 3, 'Info': 4 };
    findings.sort((a, b) => severityOrder[a.severity] - severityOrder[b.severity]);

    // Build severity summary
    const severityCounts = {};
    findings.forEach(f => {
        severityCounts[f.severity] = (severityCounts[f.severity] || 0) + 1;
    });

    summaryEl.innerHTML = Object.entries(severityCounts)
        .map(([sev, count]) => {
            return `<div class="severity-count ${getSeverityColor(sev).toLowerCase()}">
                <span class="severity-label">${sev}</span>
                <span class="severity-number">${count}</span>
            </div>`;
        })
        .join('');

    // Build findings list
    findingsList.innerHTML = findings.map((f, idx) => {
        return `
            <div class="finding-card">
                <div class="finding-header" onclick="toggleFinding(${idx})">
                    <span class="severity-badge ${getSeverityColor(f.severity)}">
                        ${f.severity}
                    </span>
                    <div class="finding-title">${f.type}</div>
                    <span class="finding-module">${f.module}</span>
                    <span class="finding-toggle">▶</span>
                </div>
                <div class="finding-body" id="finding-${idx}">
                    <div class="finding-detail-row">
                        <div class="finding-detail-label">URL:</div>
                        <div class="finding-detail-value url">
                            <a href="${f.url}" target="_blank" rel="noopener noreferrer" style="color: #0066cc; text-decoration: underline;">
                                ${escapeHtml(f.url)}
                            </a>
                        </div>
                    </div>
                    <div class="finding-detail-row">
                        <div class="finding-detail-label">Payload:</div>
                        <div class="finding-detail-value">${escapeHtml(f.payload)}</div>
                    </div>
                    <div class="finding-detail-row">
                        <div class="finding-detail-label">Evidence:</div>
                        <div class="finding-detail-value">${escapeHtml(f.evidence)}</div>
                    </div>
                    <div class="finding-remediation">
                        <div class="finding-remediation-title">Remediation:</div>
                        <div>${escapeHtml(f.remediation)}</div>
                    </div>
                </div>
            </div>
        `;
    }).join('');

    summarySection.style.display = 'block';
    findingsSection.style.display = 'block';
    showToast(`Scan complete. Found ${findings.length} vulnerability(ies).`, 'success');
}

function toggleFinding(idx) {
    const header = event.currentTarget;
    const body = document.getElementById(`finding-${idx}`);
    const toggle = header.querySelector('.finding-toggle');

    header.classList.toggle('expanded');
    body.classList.toggle('open');
    toggle.classList.toggle('open');
}

// ── Scan History ───────────────────────────────────────────────────────────

async function loadScanHistory() {
    try {
        const scans = await api.listScans();
        const historyEl = document.getElementById('scanHistory');

        if (!scans || scans.length === 0) {
            historyEl.innerHTML = '<p class="placeholder">No scans yet</p>';
            return;
        }

        historyEl.innerHTML = scans.map(scan => {
            const isActive = currentScan && currentScan.id === scan.id;
            return `
                <div class="scan-item ${isActive ? 'active' : ''}" onclick="loadScanResult('${scan.id}')">
                    <div class="scan-item-url">${formatUrl(scan.url)}</div>
                    <div class="scan-item-meta">
                        <strong>${scan.findings_count}</strong> finding(s) • ${scan.status}
                    </div>
                    <div class="scan-item-meta">
                        ${new Date(scan.start_time).toLocaleString()}
                    </div>
                </div>
            `;
        }).join('');
    } catch (error) {
        console.error('Failed to load scan history:', error);
    }
}

async function loadScanResult(scanId) {
    try {
        const scan = await api.getScanStatus(scanId);
        currentScan = {
            id: scan.id,
            url: scan.url,
            lastLogCount: scan.log ? scan.log.length : 0
        };

        displayResults();

        // Update status
        const statusEl = document.getElementById('scanStatus');
        statusEl.textContent = scan.status.charAt(0).toUpperCase() + scan.status.slice(1);
        statusEl.className = `status-badge status-${scan.status}`;

        // Update log
        const logEl = document.getElementById('scanLog');
        if (scan.log && scan.log.length > 0) {
            logEl.innerHTML = scan.log
                .map(line => `<p class="log-line">${line}</p>`)
                .join('');
        }

        // Show findings if complete
        if (scan.status === 'complete') {
            displayFindings(scan.findings);
            document.getElementById('downloadReportBtn').style.display = 'inline-block';
            document.getElementById('stopScanBtn').style.display = 'none';
        } else {
            document.getElementById('downloadReportBtn').style.display = 'none';
            document.getElementById('stopScanBtn').style.display = 'inline-block';
        }

        // Update history UI
        document.querySelectorAll('.scan-item').forEach(item => {
            item.classList.remove('active');
        });
        // Safari fix: check if event exists before accessing currentTarget
        if (event && event.currentTarget) {
            event.currentTarget.classList.add('active');
        }

        stopPolling();
    } catch (error) {
        showToast('Failed to load scan: ' + error.message, 'error');
    }
}

// ── Report Download ───────────────────────────────────────────────────────

const downloadBtn = document.getElementById('downloadReportBtn');
if (downloadBtn) {
    downloadBtn.addEventListener('click', () => {
        if (currentScan) {
            api.downloadReport(currentScan.id);
            showToast('Downloading PDF report...', 'success');
        }
    });
}


// ── Stop Scan Button ───────────────────────────────────────────────────────

const stopBtn = document.getElementById('stopScanBtn');
if (stopBtn) {
    stopBtn.addEventListener('click', async () => {
        if (currentScan) {
            try {
                stopBtn.disabled = true;
                await api.stopScan(currentScan.id);
                showToast('Scan stop requested', 'info');
            } catch (error) {
                showToast('Failed to stop scan: ' + error.message, 'error');
                stopBtn.disabled = false;
            }
        }
    });
}

// ── Utilities ─────────────────────────────────────────────────────────────--

function escapeHtml(text) {
    const map = {
        '&': '&amp;',
        '<': '&lt;',
        '>': '&gt;',
        '"': '&quot;',
        "'": '&#039;'
    };
    return String(text).replace(/[&<>"']/g, m => map[m]);
}

// ── Initialization ─────────────────────────────────────────────────────────

document.addEventListener('DOMContentLoaded', () => {
    loadScanHistory();
});
