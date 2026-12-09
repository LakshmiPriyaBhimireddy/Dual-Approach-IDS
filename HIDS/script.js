// Sample data for the dashboard
const sampleData = {
    threats: [
        { type: 'DDoS', signature: 15, anomaly: 3, total: 18 },
        { type: 'Port Scan', signature: 8, anomaly: 1, total: 9 },
        { type: 'SQL Injection', signature: 12, anomaly: 0, total: 12 },
        { type: 'Malware', signature: 5, anomaly: 2, total: 7 },
        { type: 'Brute Force', signature: 3, anomaly: 4, total: 7 },
        { type: 'Zero-Day Exploit', signature: 2, anomaly: 3, total: 5 },
        { type: 'Ransomware', signature: 4, anomaly: 1, total: 5 }
    ],
    recentAlerts: [
        { 
            id: 1, 
            time: '14:23:45', 
            severity: 'critical', 
            title: 'DDoS Attack Detected', 
            description: 'Multiple SYN flood requests from 192.168.1.100',
            source: '192.168.1.100',
            destination: '10.0.0.50',
            method: 'signature',
            protocol: 'TCP',
            packets: 45230,
            bytesTransferred: '2.3GB',
            country: 'Unknown',
            asn: 'AS12345'
        },
        { 
            id: 2, 
            time: '14:20:12', 
            severity: 'high', 
            title: 'Suspicious Port Scanning', 
            description: 'Rapid port scanning activity detected from 203.0.113.45',
            source: '203.0.113.45',
            destination: '10.0.0.25',
            method: 'anomaly',
            protocol: 'TCP',
            packets: 12456,
            bytesTransferred: '156MB',
            country: 'China',
            asn: 'AS9808'
        },
        { 
            id: 3, 
            time: '14:15:33', 
            severity: 'medium', 
            title: 'Potential SQL Injection', 
            description: 'SQL keywords detected in HTTP request payload',
            source: '198.51.100.23',
            destination: '10.0.0.80',
            method: 'signature',
            protocol: 'HTTP',
            packets: 8,
            bytesTransferred: '24KB',
            country: 'Russia',
            asn: 'AS39798'
        },
        { 
            id: 4, 
            time: '14:10:05', 
            severity: 'low', 
            title: 'Unusual Login Pattern', 
            description: 'Multiple failed login attempts detected from single IP',
            source: '192.168.1.150',
            destination: '10.0.0.10',
            method: 'anomaly',
            protocol: 'SSH',
            packets: 156,
            bytesTransferred: '78KB',
            country: 'India',
            asn: 'AS16509'
        },
        { 
            id: 5, 
            time: '14:05:22', 
            severity: 'high', 
            title: 'Ransomware Signature Match', 
            description: 'Known ransomware pattern WannaCry detected',
            source: '172.16.0.50',
            destination: '10.0.0.100',
            method: 'signature',
            protocol: 'SMB',
            packets: 342,
            bytesTransferred: '512MB',
            country: 'Brazil',
            asn: 'AS27699'
        },
        { 
            id: 6, 
            time: '14:00:11', 
            severity: 'critical', 
            title: 'Zero-Day Exploit Attempt', 
            description: 'Unusual binary pattern suggests zero-day vulnerability',
            source: '203.0.113.88',
            destination: '10.0.0.75',
            method: 'anomaly',
            protocol: 'HTTP',
            packets: 2345,
            bytesTransferred: '890MB',
            country: 'North Korea',
            asn: 'AS131279'
        }
    ],
    performance: {
        signature: { accuracy: 95, precision: 92, recall: 88 },
        anomaly: { accuracy: 85, precision: 78, recall: 82 }
    },
    networkMetrics: {
        packetLossRate: 0.12,
        avgLatency: 24.5,
        cpuUsage: 42,
        memoryUsage: 58,
        bandwidthUtilization: 65,
        uptime: 99.97
    },
    trafficSources: [
        { country: 'USA', packets: 45000, percentage: 28 },
        { country: 'China', packets: 32000, percentage: 20 },
        { country: 'India', packets: 28000, percentage: 17 },
        { country: 'Russia', packets: 25000, percentage: 15 },
        { country: 'Others', packets: 40000, percentage: 20 }
    ],
    detectionMethods: {
        signatureDetected: 48,
        anomalyDetected: 22,
        hybridApproach: 8,
        falsePositives: 3
    },
    threatTrend: [
        { time: '00:00', threats: 5 },
        { time: '04:00', threats: 8 },
        { time: '08:00', threats: 12 },
        { time: '12:00', threats: 18 },
        { time: '16:00', threats: 24 },
        { time: '20:00', threats: 28 },
        { time: '24:00', threats: 24 }
    ]
    ,
    signatures: [
        { id: 101, name: 'SYN Flood Detector', pattern: 'TCP SYN flood', severity: 'critical', matches: 15, enabled: true, description: 'Detects SYN flood patterns by tracking half-open TCP connections.', lastUpdated: '2025-11-01' },
        { id: 102, name: 'SQLi Pattern', pattern: "(SELECT|UNION|INSERT|UPDATE).*FROM", severity: 'high', matches: 12, enabled: true, description: 'Signature for common SQL injection payloads.', lastUpdated: '2025-10-20' },
           { id: 'sig-001', name: 'SQL Injection - Basic', pattern: "(?:')|(?:--)|(/\*\*)|(?:\\b(select|union|insert|update|delete)\\b)", severity: 'high', enabled: true, description: 'Detects classic SQL injection keywords and comment patterns.' },
           { id: 'sig-002', name: 'XSS - Basic', pattern: "<script\\b[^>]*>([\\s\\S]*?)<\\/script>", severity: 'medium', enabled: true, description: 'Basic script tag detection for reflected/stored XSS.' },
           { id: 'sig-003', name: 'Brute Force - SSH', pattern: 'Failed password for', severity: 'medium', enabled: false, description: 'Common OpenSSH failed password message seen during brute force attempts.' },
           { id: 'sig-004', name: 'Port Scan - SYN', pattern: 'SYN scan', severity: 'low', enabled: true, description: 'Detects indicative text for SYN scanning tools in logs.' }
    ]
};

// Chart instances
let threatChart, performanceChart;

// Initialize the dashboard
document.addEventListener('DOMContentLoaded', function() {
    initializeDashboard();
    setupEventListeners();
    startLiveUpdates();
    initializePacketFlow();
});

function initializeDashboard() {
    updateTime();
    initializeCharts();
    // apply signatures to existing alerts before rendering
    applySignaturesToAlerts();
    loadRecentAlerts();
    loadAlertsTable();
    loadNetworkMetrics();
    loadDetectionStats();
    // populate additional tabs immediately
    loadTrafficAnalysis();
    loadSignatures();
    loadAnomalies();
    setupSettings();
    setupAnomalyControls();
}

// Populate Traffic Analysis tab
function loadTrafficAnalysis() {
    // Bandwidth, latency, packet loss
    const bw = document.getElementById('bandwidthUtilization');
    const lat = document.getElementById('avgLatency');
    const loss = document.getElementById('packetLoss');
    if (bw) bw.textContent = sampleData.networkMetrics.bandwidthUtilization + '%';
    if (lat) lat.textContent = sampleData.networkMetrics.avgLatency + 'ms';
    if (loss) loss.textContent = sampleData.networkMetrics.packetLossRate + '%';

    // Top sources list
    const ul = document.getElementById('topSources');
    if (ul) {
        ul.innerHTML = '';
        // Render packet transfers as Destination ⇄ Source — packets
        sampleData.trafficSources.forEach((src, i) => {
            const li = document.createElement('li');
            const srcIp = `10.0.${i}.10`;
            const dstIp = `10.0.${i}.${20 + i}`;
            li.textContent = `${dstIp} ⇄ ${srcIp} — ${src.packets.toLocaleString()} packets`;
            ul.appendChild(li);
        });
    }

    // Small traffic chart (reuse Chart.js)
    const ctx = document.getElementById('trafficChart');
    if (ctx) {
        try {
            const trafficCtx = ctx.getContext('2d');
            if (window.trafficChart) window.trafficChart.destroy();
            window.trafficChart = new Chart(trafficCtx, {
                type: 'pie',
                data: {
                    labels: sampleData.trafficSources.map(s => s.country),
                    datasets: [{
                        data: sampleData.trafficSources.map(s => s.packets),
                        backgroundColor: ['#3b82f6','#8b5cf6','#10b981','#f59e0b','#ef4444']
                    }]
                },
                options: { responsive: true }
            });
        } catch (e) {
            console.warn('Traffic chart init failed', e);
        }
    }

    // Populate additional traffic summaries, protocol breakdown and top talkers
    try {
        // total packets (derive from trafficSources)
        const totalPackets = sampleData.trafficSources.reduce((acc, s) => acc + (s.packets || 0), 0);
        const topCountry = sampleData.trafficSources.slice().sort((a,b)=> (b.packets||0)-(a.packets||0))[0];
        const elTotal = document.getElementById('trafficTotalPackets');
        const elTopCountry = document.getElementById('trafficTopCountry');
        if (elTotal) elTotal.textContent = totalPackets.toLocaleString();
        if (elTopCountry) elTopCountry.textContent = topCountry ? topCountry.country : '—';

        // Protocol breakdown (use sample or fallback)
        const protocols = sampleData.networkProtocols || [
            { name: 'HTTP', value: 48 },
            { name: 'TCP', value: 28 },
            { name: 'UDP', value: 18 },
            { name: 'ICMP', value: 6 }
        ];
        const protoContainer = document.getElementById('protocolBreakdown');
        if (protoContainer) {
            protoContainer.innerHTML = '';
            protocols.forEach(p => {
                const span = document.createElement('span');
                const cls = p.name.toLowerCase();
                span.className = `protocol-badge ${cls}`;
                span.textContent = `${p.name}: ${p.value}%`;
                protoContainer.appendChild(span);
            });
        }

        // Top talkers table (synthesize demo IPs from sources)
        const topBody = document.getElementById('topTalkersBody');
        if (topBody) {
            topBody.innerHTML = '';
            // create top 5 talkers derived from trafficSources
            const talkers = sampleData.trafficSources.slice(0,5).map((s, idx) => ({
                ip: `192.0.${Math.floor(Math.random()*255)}.${20 + idx}`,
                packets: s.packets,
                country: s.country
            }));
            talkers.forEach(t => {
                const tr = document.createElement('tr');
                tr.innerHTML = `<td>${t.ip}</td><td>${t.packets.toLocaleString()}</td><td>${t.country}</td>`;
                topBody.appendChild(tr);
            });
        }

        // Bandwidth chart (small line chart showing bandwidth trend)
        const bwCtxEl = document.getElementById('bandwidthChart');
        if (bwCtxEl) {
            try {
                const bwCtx = bwCtxEl.getContext('2d');
                if (window.bandwidthChart) window.bandwidthChart.destroy();
                // Use threatTrend as time series proxy for demo bandwidth values
                const labels = (sampleData.threatTrend || []).map(t => t.time);
                const dataPoints = (sampleData.threatTrend || []).map(t => Math.max(50, (t.threats || 0) * 120));
                window.bandwidthChart = new Chart(bwCtx, {
                    type: 'line',
                    data: {
                        labels,
                        datasets: [{
                            label: 'Bandwidth (kbps)',
                            data: dataPoints,
                            borderColor: '#3b82f6',
                            backgroundColor: 'rgba(59,130,246,0.08)',
                            fill: true,
                            tension: 0.3,
                            pointRadius: 2
                        }]
                    },
                    options: { responsive: true, plugins: { legend: { display: false } }, scales: { x: { ticks: { color: '#94a3b8' } }, y: { ticks: { color: '#94a3b8' } } } }
                });
            } catch (e) { console.warn('Bandwidth chart failed', e); }
        }
    } catch (e) { console.warn('Error populating extra traffic UI', e); }
}

// Populate Signatures tab
function loadSignatures() {
    const tbody = document.getElementById('signaturesTableBody');
    if (!tbody) return;
    tbody.innerHTML = '';
    // Render signatures from sampleData.signatures
    // Recalculate matches based on current alerts
    (sampleData.signatures || []).forEach(sig => {
        const matchCount = sampleData.recentAlerts.filter(a => a.matchedSignatureId === sig.id).length;
        const tr = document.createElement('tr');
        const statusText = sig.enabled ? 'Enabled' : 'Disabled';
        const toggleLabel = sig.enabled ? 'Disable' : 'Enable';
        // Use a special red class for the Disable button to make it visually prominent
        const toggleClass = sig.enabled ? 'btn btn-sm btn-disable' : 'btn btn-sm btn-primary';
        tr.innerHTML = `
            <td>${sig.name}</td>
            <td>${matchCount}</td>
            <td>${sig.severity.toUpperCase()}</td>
            <td>${statusText}</td>
            <td>
                <button class="btn btn-sm" onclick="viewSignatureDetails('${sig.id}')">Details</button>
                <button class="${toggleClass}" onclick="toggleSignature('${sig.id}')">${toggleLabel}</button>
            </td>
        `;
        tbody.appendChild(tr);
    });
}

// Toggle signature enabled/disabled
function toggleSignature(id) {
    const sig = (sampleData.signatures || []).find(s => s.id === id);
    if (!sig) return;
    sig.enabled = !sig.enabled;
    loadSignatures();
}

// Show signature details in an alert modal or console
function viewSignatureDetails(id) {
    const sig = (sampleData.signatures || []).find(s => s.id == id);
    if (!sig) return;
    // Helper to escape HTML for safe insertion
    function escapeHtml(str) {
        if (typeof str !== 'string') return str;
        return str.replace(/[&<>"']/g, function (m) {
            return ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'})[m];
        });
    }

    const modal = document.getElementById('signatureModal');
    const title = document.getElementById('signatureModalTitle');
    const content = document.getElementById('modalSignatureContent');
    const toggleBtn = document.getElementById('signatureToggleBtn');
    const copyBtn = document.getElementById('signatureCopyBtn');
    const closeBtn = document.getElementById('signatureCloseBtn');
    const closeX = document.getElementById('closeSignatureModal');

    title.textContent = sig.name || 'Signature Details';
    content.innerHTML = `
        <p><strong>Pattern:</strong> <code id="sigPattern">${escapeHtml(sig.pattern)}</code></p>
        <p><strong>Severity:</strong> ${escapeHtml(sig.severity || '')}</p>
        <p><strong>Enabled:</strong> ${sig.enabled ? 'Yes' : 'No'}</p>
        <p><strong>Matches:</strong> ${typeof sig.matches !== 'undefined' ? sig.matches : sampleData.recentAlerts.filter(a => a.matchedSignatureId == sig.id).length}</p>
        <p><strong>Last Updated:</strong> ${escapeHtml(sig.lastUpdated || 'N/A')}</p>
        <hr>
        <p style="color:var(--secondary);">${escapeHtml(sig.description || '')}</p>
    `;

    // Configure toggle button
    function refreshToggleBtn() {
        toggleBtn.textContent = sig.enabled ? 'Disable' : 'Enable';
        toggleBtn.className = sig.enabled ? 'btn btn-disable' : 'btn btn-primary';
    }
    refreshToggleBtn();

    // Remove previous handlers to avoid duplicates
    toggleBtn.onclick = null;
    copyBtn.onclick = null;
    closeBtn.onclick = null;
    closeX.onclick = null;

    toggleBtn.onclick = () => {
        toggleSignature(sig.id);
        // update local sig reference and UI
        const updated = (sampleData.signatures || []).find(s => s.id == sig.id);
        if (updated) {
            sig.enabled = updated.enabled;
        }
        refreshToggleBtn();
        // Update signatures table and stats
        loadSignatures();
    };

    copyBtn.onclick = () => {
        try {
            navigator.clipboard.writeText(sig.pattern || '');
            // small in-page feedback
            copyBtn.textContent = 'Copied';
            setTimeout(() => { copyBtn.textContent = 'Copy Pattern'; }, 1400);
        } catch (e) {
            alert('Copy failed — select and copy manually.');
        }
    };

    function closeModal() {
        modal.classList.remove('active');
    }

    closeBtn.onclick = closeModal;
    closeX.onclick = closeModal;

    // show modal
    modal.classList.add('active');
    console.log('Signature Details:', sig);
}

// Export signature helpers to window for onclick access
window.toggleSignature = toggleSignature;
window.viewSignatureDetails = viewSignatureDetails;

// Populate Anomaly Detection tab
function loadAnomalies() {
    const container = document.getElementById('anomalyList');
    if (!container) return;
    container.innerHTML = '';
    const anomalies = sampleData.recentAlerts.filter(a => a.method === 'anomaly');
    if (anomalies.length === 0) {
        container.textContent = 'No anomalies detected.';
        return;
    }
    anomalies.forEach(a => {
        const card = document.createElement('div');
        card.className = 'anomaly-item';
        card.innerHTML = `<h4>${a.title} <span class="severity">${a.severity}</span></h4>
            <p>${a.description}</p>
            <p><strong>Source:</strong> ${a.source} — <strong>Destination:</strong> ${a.destination}</p>`;
        container.appendChild(card);
    });
    updateAnomalyCount();
}

// Generate and insert sample anomaly alerts
function addSampleAnomalies(count = 3) {
    const samples = [
        {
            time: new Date().toLocaleTimeString(),
            severity: 'high',
            title: 'Unusual Outbound Traffic Spike',
            description: 'Large volumes of outbound traffic to a rare destination detected',
            source: '10.10.10.' + Math.floor(Math.random() * 255),
            destination: '185.199.108.' + Math.floor(Math.random() * 255),
            method: 'anomaly',
            protocol: 'TCP',
            packets: Math.floor(5000 + Math.random() * 20000),
            bytesTransferred: Math.floor(1e5 + Math.random() * 5e7) + 'B'
        },
        {
            time: new Date().toLocaleTimeString(),
            severity: 'medium',
            title: 'Sudden DNS Request Burst',
            description: 'High rate of DNS requests with random subdomains',
            source: '192.0.2.' + Math.floor(Math.random() * 255),
            destination: '8.8.8.8',
            method: 'anomaly',
            protocol: 'UDP',
            packets: Math.floor(200 + Math.random() * 2000),
            bytesTransferred: Math.floor(1e3 + Math.random() * 1e6) + 'B'
        },
        {
            time: new Date().toLocaleTimeString(),
            severity: 'low',
            title: 'Unusual Port Sequence',
            description: 'Device scanned a narrow port range repeatedly with odd intervals',
            source: '203.0.113.' + Math.floor(Math.random() * 255),
            destination: '10.0.0.' + Math.floor(Math.random() * 255),
            method: 'anomaly',
            protocol: 'TCP',
            packets: Math.floor(50 + Math.random() * 500),
            bytesTransferred: Math.floor(1e2 + Math.random() * 1e5) + 'B'
        }
    ];

    for (let i = 0; i < count; i++) {
        const item = samples[i % samples.length];
        // shallow clone and give unique id
            const alert = Object.assign({}, item, { id: Date.now() + Math.floor(Math.random() * 1000) });
            try { normalizeAlert(alert); } catch (e) {}
            // add at the top so it's visible
            sampleData.recentAlerts.unshift(alert);
    }

    // Apply signature matching (in case a signature would match)
    applySignaturesToAlerts();

    // Refresh UI
    loadAnomalies();
    loadRecentAlerts();
    loadAlertsTable();
    updateAlertStats();
    updateAnomalyCount();
    try { populateTopIPs(); } catch (e) {}
}

// expose to window for onclick
window.addSampleAnomalies = addSampleAnomalies;

// Setup anomaly controls
function setupAnomalyControls() {
    const btn = document.getElementById('addAnomaliesBtn');
    if (btn) btn.addEventListener('click', () => addSampleAnomalies(3));
    // also update count on load
    updateAnomalyCount();
}

function updateAnomalyCount() {
    const el = document.getElementById('anomalyCount');
    if (!el) return;
    const count = sampleData.recentAlerts.filter(a => a.method === 'anomaly').length;
    el.textContent = count;
}

// Setup Settings tab controls
function setupSettings() {
    const exportBtn = document.getElementById('exportAlertsBtn');
    if (exportBtn) exportBtn.addEventListener('click', () => {
        const data = exportAlertsData();
        // Trigger download as JSON
        const blob = new Blob([JSON.stringify(data, null, 2)], {type: 'application/json'});
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url; a.download = 'alerts_export.json';
        document.body.appendChild(a); a.click(); a.remove(); URL.revokeObjectURL(url);
    });

    const autoToggle = document.getElementById('autoRefreshToggle');
    const intervalInput = document.getElementById('refreshInterval');
    if (autoToggle && intervalInput) {
        // Simple auto-refresh implementation that controls start/stop of updates
        let autoIntervalId = null;
        function startAuto() {
            stopAuto();
            const secs = parseInt(intervalInput.value) || 10;
            autoIntervalId = setInterval(() => {
                // refresh charts and lists
                initializeCharts();
                loadRecentAlerts();
                loadAlertsTable();
                loadTrafficAnalysis();
                loadSignatures();
                loadAnomalies();
            }, secs * 1000);
        }
        function stopAuto() { if (autoIntervalId) { clearInterval(autoIntervalId); autoIntervalId = null; } }
        if (autoToggle.checked) startAuto();
        autoToggle.addEventListener('change', () => autoToggle.checked ? startAuto() : stopAuto());
        intervalInput.addEventListener('change', () => { if (autoToggle.checked) startAuto(); });
    }
}

function setupEventListeners() {
    // Navigation
    document.querySelectorAll('.nav-item').forEach(item => {
        item.addEventListener('click', function(e) {
            e.preventDefault();
            const tab = this.getAttribute('data-tab');
            switchTab(tab);
        });
    });

    // Simulate Attack button
    document.getElementById('simulateAttack').addEventListener('click', simulateAttack);

    // Modal controls
    document.querySelector('.close-modal').addEventListener('click', closeModal);
    document.getElementById('ignoreAlert').addEventListener('click', closeModal);
    document.getElementById('investigateAlert').addEventListener('click', investigateAlert);

    // Close modal when clicking outside
    document.getElementById('alertModal').addEventListener('click', function(e) {
        if (e.target === this) closeModal();
    });

    // Filter controls
    document.getElementById('alertSeverityFilter').addEventListener('change', filterAlerts);
    document.getElementById('alertTypeFilter').addEventListener('change', filterAlerts);

    // Threat time range selector
    const threatRange = document.getElementById('threatTimeRange');
    if (threatRange) {
        threatRange.addEventListener('change', (e) => {
            updateThreatChart(e.target.value);
        });
    }
}

// Update the threat chart datasets and summary badges based on selected time range
function updateThreatChart(range) {
    if (!threatChart) return;
    // Simple demo scaling factors for ranges — replace with real time-sliced data when available
    const factors = { '1h': 0.25, '6h': 1, '24h': 4 };
    const factor = factors[range] || 1;

    try {
        const sigData = sampleData.threats.map(t => Math.round((t.signature || 0) * factor));
        const anomData = sampleData.threats.map(t => Math.round((t.anomaly || 0) * factor));

        // Update chart datasets
        if (threatChart.data && threatChart.data.datasets && threatChart.data.datasets.length >= 2) {
            threatChart.data.datasets[0].data = sigData;
            threatChart.data.datasets[1].data = anomData;
            threatChart.update();
        }

        // Update summary badges to reflect selected range
        const sigSum = sigData.reduce((a,b) => a + b, 0);
        const anomSum = anomData.reduce((a,b) => a + b, 0);
        const totals = sampleData.threats.map((t,i) => ({ type: t.type, total: (sigData[i]||0) + (anomData[i]||0) }));
        const top = totals.slice().sort((a,b) => b.total - a.total)[0];
        const elSig = document.getElementById('threatSignatureCount');
        const elAnom = document.getElementById('threatAnomalyCount');
        const elTop = document.getElementById('threatTopType');
        if (elSig) elSig.textContent = sigSum.toLocaleString();
        if (elAnom) elAnom.textContent = anomSum.toLocaleString();
        if (elTop) elTop.textContent = top ? top.type : '—';
    } catch (e) {
        console.warn('updateThreatChart error', e);
    }
}

function switchTab(tabName) {
    // Update navigation
    document.querySelectorAll('.nav-item').forEach(item => {
        item.classList.remove('active');
    });
    document.querySelector(`[data-tab="${tabName}"]`).classList.add('active');

    // Update tab content
    document.querySelectorAll('.tab-content').forEach(tab => {
        tab.classList.remove('active');
    });
    document.getElementById(tabName).classList.add('active');
}

function updateTime() {
    const now = new Date();
    document.getElementById('currentTime').textContent = 
        now.toLocaleDateString() + ' ' + now.toLocaleTimeString();
    
    document.getElementById('lastUpdate').textContent = 
        'Last update: ' + now.toLocaleTimeString();
}

function initializeCharts() {
    // Threat Distribution Chart
    const threatCtx = document.getElementById('threatChart').getContext('2d');
    threatChart = new Chart(threatCtx, {
        type: 'bar',
        data: {
            labels: sampleData.threats.map(t => t.type),
            datasets: [
                {
                    label: 'Signature Detection',
                    data: sampleData.threats.map(t => t.signature),
                    backgroundColor: 'rgba(59, 130, 246, 0.8)',
                    borderColor: 'rgb(59, 130, 246)',
                    borderWidth: 1
                },
                {
                    label: 'Anomaly Detection',
                    data: sampleData.threats.map(t => t.anomaly),
                    backgroundColor: 'rgba(139, 92, 246, 0.8)',
                    borderColor: 'rgb(139, 92, 246)',
                    borderWidth: 1
                }
            ]
        },
        options: {
            responsive: true,
            plugins: {
                legend: {
                    position: 'top',
                    labels: {
                        color: '#94a3b8',
                        font: { size: 12 }
                    }
                },
                title: {
                    display: true,
                    text: 'Threat Detection by Type',
                    color: '#94a3b8'
                }
            },
            scales: {
                y: {
                    beginAtZero: true,
                    ticks: {
                        color: '#94a3b8'
                    },
                    grid: {
                        color: 'rgba(255, 255, 255, 0.1)'
                    }
                },
                x: {
                    ticks: {
                        color: '#94a3b8'
                    },
                    grid: {
                        color: 'rgba(255, 255, 255, 0.1)'
                    }
                }
            }
        }
    });

    // Populate quick threat summary badges
    try {
        const sigSum = sampleData.threats.reduce((acc, t) => acc + (t.signature || 0), 0);
        const anomSum = sampleData.threats.reduce((acc, t) => acc + (t.anomaly || 0), 0);
        const top = sampleData.threats.slice().sort((a,b) => (b.total || (b.signature + b.anomaly)) - (a.total || (a.signature + a.anomaly)))[0];
        const topLabel = top ? top.type : '—';
        const elSig = document.getElementById('threatSignatureCount');
        const elAnom = document.getElementById('threatAnomalyCount');
        const elTop = document.getElementById('threatTopType');
        if (elSig) elSig.textContent = sigSum.toLocaleString();
        if (elAnom) elAnom.textContent = anomSum.toLocaleString();
        if (elTop) elTop.textContent = topLabel;
    } catch (e) { console.warn('Failed to populate threat summary badges', e); }

    // Performance Chart
    const performanceCtx = document.getElementById('performanceChart').getContext('2d');
    performanceChart = new Chart(performanceCtx, {
        type: 'radar',
        data: {
            labels: ['Accuracy', 'Precision', 'Recall'],
            datasets: [
                {
                    label: 'Signature-Based',
                    data: [
                        sampleData.performance.signature.accuracy,
                        sampleData.performance.signature.precision,
                        sampleData.performance.signature.recall
                    ],
                    backgroundColor: 'rgba(59, 130, 246, 0.2)',
                    borderColor: 'rgb(59, 130, 246)',
                    borderWidth: 2,
                    pointBackgroundColor: 'rgb(59, 130, 246)'
                },
                {
                    label: 'Anomaly-Based',
                    data: [
                        sampleData.performance.anomaly.accuracy,
                        sampleData.performance.anomaly.precision,
                        sampleData.performance.anomaly.recall
                    ],
                    backgroundColor: 'rgba(139, 92, 246, 0.2)',
                    borderColor: 'rgb(139, 92, 246)',
                    borderWidth: 2,
                    pointBackgroundColor: 'rgb(139, 92, 246)'
                }
            ]
        },
        options: {
            responsive: true,
            scales: {
                r: {
                    angleLines: {
                        color: 'rgba(255, 255, 255, 0.1)'
                    },
                    grid: {
                        color: 'rgba(255, 255, 255, 0.1)'
                    },
                    pointLabels: {
                        color: '#94a3b8'
                    },
                    ticks: {
                        color: '#94a3b8',
                        backdropColor: 'transparent'
                    },
                    suggestedMin: 50,
                    suggestedMax: 100
                }
            },
            plugins: {
                legend: {
                    position: 'top',
                    labels: {
                        color: '#94a3b8',
                        font: { size: 12 }
                    }
                }
            }
        }
    });

    // Populate detection performance quick stats
    try {
        const sigAcc = sampleData.performance && sampleData.performance.signature ? sampleData.performance.signature.accuracy : null;
        const anomAcc = sampleData.performance && sampleData.performance.anomaly ? sampleData.performance.anomaly.accuracy : null;
        const fp = sampleData.detectionMethods ? (sampleData.detectionMethods.falsePositives || 0) : 0;
        const elSigA = document.getElementById('sigAccuracy');
        const elAnomA = document.getElementById('anomAccuracy');
        const elFp = document.getElementById('falsePositives');
        if (elSigA) elSigA.textContent = sigAcc !== null ? `${sigAcc}%` : 'N/A';
        if (elAnomA) elAnomA.textContent = anomAcc !== null ? `${anomAcc}%` : 'N/A';
        if (elFp) elFp.textContent = fp;
    } catch (e) { console.warn('Failed to populate performance summary badges', e); }
}

function loadRecentAlerts() {
    const container = document.getElementById('recentAlertsList');
    if (!container) return;
    container.innerHTML = '';

    // Determine alerts to show: prefer passed-in list, else use recentAlerts sorted by newest
    const alertsToShow = arguments.length && arguments[0] ? arguments[0].slice(0, 5) : (sampleData.recentAlerts || []).slice().sort((a,b) => (b.id || 0) - (a.id || 0)).slice(0,5);

    alertsToShow.forEach(alert => {
        const alertElement = document.createElement('div');
        alertElement.className = `alert-item ${alert.severity}`;
        alertElement.innerHTML = `
            <div class="alert-icon ${getSeverityColor(alert.severity)}">
                <i class="fas ${getAlertIcon(alert.method)}"></i>
            </div>
            <div class="alert-content">
                <div class="alert-title">${alert.title}</div>
                <div class="alert-meta">${alert.protocol || ''} • ${alert.packets ? alert.packets.toLocaleString() + ' pkts' : 'N/A'}</div>
            </div>
            <div class="alert-time">${alert.time || ''}</div>
            <div class="alert-actions">
                <button class="btn btn-sm" data-id="${alert.id}" data-action="view">View</button>
                <button class="btn btn-sm btn-primary" data-id="${alert.id}" data-action="investigate">Investigate</button>
            </div>
        `;

        // Click handlers for action buttons
        alertElement.querySelectorAll('button').forEach(btn => {
            btn.addEventListener('click', (e) => {
                const id = parseInt(btn.getAttribute('data-id')) || btn.getAttribute('data-id');
                const action = btn.getAttribute('data-action');
                if (action === 'view') viewAlert(id);
                if (action === 'investigate') {
                    const a = sampleData.recentAlerts.find(r => r.id == id) || {};
                    showAlertModal(a);
                    // start investigation shortly after modal opens
                    setTimeout(() => investigateAlert(), 300);
                }
            });
        });

        // Make entire item clickable to view
        alertElement.addEventListener('click', (e) => {
            // ignore clicks from buttons
            if (e.target.tagName.toLowerCase() === 'button') return;
            viewAlert(alert.id);
        });

        container.appendChild(alertElement);
    });
}

function loadAlertsTable() {
    const tbody = document.getElementById('alertsTableBody');
    tbody.innerHTML = '';

    const alertsToList = arguments.length && arguments[0] ? arguments[0] : sampleData.recentAlerts;

    alertsToList.forEach(alert => {
        const row = document.createElement('tr');
        // show matched signature name if available
        const methodLabel = (alert.matchedSignatureName) ? `${(alert.method||'').toUpperCase()} — ${alert.matchedSignatureName}` : (alert.method||'').toUpperCase();
        row.innerHTML = `
            <td>${alert.time}</td>
            <td><span class="severity-badge severity-${alert.severity}">${alert.severity.toUpperCase()}</span></td>
            <td>${alert.source}</td>
            <td>${alert.destination}</td>
            <td>${alert.description}</td>
            <td><span class="method-badge ${alert.method}">${methodLabel}</span></td>
            <td>
                <button class="btn btn-sm" onclick="viewAlert(${alert.id})">View</button>
                <button class="btn btn-sm btn-danger" onclick="dismissAlert(${alert.id})">Dismiss</button>
            </td>
        `;
        tbody.appendChild(row);
    });
}

function filterAlerts() {
    const severityFilter = document.getElementById('alertSeverityFilter').value;
    const typeFilter = document.getElementById('alertTypeFilter').value;

    // Build filtered list based on selected filters
    const filtered = sampleData.recentAlerts.filter(a => {
        const severityMatch = (severityFilter === 'all') ? true : a.severity === severityFilter;
        const typeMatch = (typeFilter === 'all') ? true : a.method === typeFilter;
        return severityMatch && typeMatch;
    });

    // Update table and recent alerts list
    loadAlertsTable(filtered);
    loadRecentAlerts(filtered);

    // Update alert count badge to reflect filtered count
    const alertCount = document.getElementById('alertCount');
    if (alertCount) alertCount.textContent = filtered.length;
}

function getSeverityColor(severity) {
    const colors = {
        critical: 'critical',
        high: 'high',
        medium: 'medium',
        low: 'low'
    };
    return colors[severity] || 'medium';
}

function getAlertIcon(method) {
    return method === 'signature' ? 'fa-fingerprint' : 'fa-brain';
}

function simulateAttack() {
    const attacks = [
        {
            severity: 'critical',
            title: 'Simulated DDoS Attack',
            description: 'Multiple SYN flood requests from simulated attacker',
            source: '192.168.1.200',
            destination: '10.0.0.50',
            method: 'signature',
            protocol: 'TCP',
            packets: 125000,
            bytesTransferred: '5.2GB'
        },
        {
            severity: 'high',
            title: 'Simulated Port Scan',
            description: 'Rapid port scanning from simulated source targeting multiple ports',
            source: '203.0.113.100',
            destination: '10.0.0.25',
            method: 'anomaly',
            protocol: 'TCP',
            packets: 15000,
            bytesTransferred: '180MB'
        },
        {
            severity: 'critical',
            title: 'Simulated Ransomware Activity',
            description: 'Suspicious file encryption pattern detected on network',
            source: '172.16.0.75',
            destination: '10.0.0.100',
            method: 'anomaly',
            protocol: 'SMB',
            packets: 8500,
            bytesTransferred: '2.1GB'
        },
        {
            severity: 'high',
            title: 'Simulated SQL Injection Attempt',
            description: 'SQL keywords and suspicious payload detected in web request',
            source: '198.51.100.50',
            destination: '10.0.0.80',
            method: 'signature',
            protocol: 'HTTP',
            packets: 24,
            bytesTransferred: '156KB'
        },
        {
            severity: 'high',
            title: 'Simulated Brute Force Attack',
            description: 'Multiple failed authentication attempts from same source',
            source: '203.0.113.77',
            destination: '10.0.0.10',
            method: 'signature',
            protocol: 'SSH',
            packets: 5000,
            bytesTransferred: '250MB'
        }
    ];

    const attack = attacks[Math.floor(Math.random() * attacks.length)];
        // normalize generated alert fields (severity, time, etc.)
        try { normalizeAlert(attack); } catch (e) {}
        showAlertModal(attack);
    
    // Update stats
    updateStats();
}

function showAlertModal(alert) {
    const modal = document.getElementById('alertModal');
    const content = document.getElementById('modalAlertContent');
    
    // Ensure alert has an id and is stored in sampleData for reporting
    if (!alert.id) {
        // assign a temporary unique id and add to recentAlerts
        alert.id = Date.now();
        // add to the top of recent alerts so user can see it
        sampleData.recentAlerts.unshift(alert);
        // refresh lists/tables to include this simulated alert
        loadRecentAlerts();
        loadAlertsTable();
    }

    // store current modal alert id for investigation
    window.currentModalAlertId = alert.id;

    // Generate detailed alert info for display
    const alertDetail = {
        ...alert,
        country: alert.source && getGeoLocation(alert.source).country,
        riskScore: generateRiskScore(alert)
    };

    // If this alert was just added to the list, refresh top IPs
    try { populateTopIPs(); } catch (e) {}

    content.innerHTML = `
        <div class="alert-details">
            <div class="alert-header ${alert.severity}">
                <h4>${alert.title}</h4>
                <span class="severity-badge severity-${alert.severity}">${alert.severity.toUpperCase()}</span>
            </div>
            <div class="alert-info">
                <div class="info-row">
                    <span class="label">Risk Score:</span>
                    <span class="value risk-${alertDetail.riskScore > 75 ? 'high' : alertDetail.riskScore > 50 ? 'medium' : 'low'}">${alertDetail.riskScore}/100</span>
                </div>
                <div class="info-row">
                    <span class="label">Source IP:</span>
                    <span class="value">${alert.source}</span>
                </div>
                <div class="info-row">
                    <span class="label">Destination IP:</span>
                    <span class="value">${alert.destination}</span>
                </div>
                <div class="info-row">
                    <span class="label">Protocol:</span>
                    <span class="value">${alert.protocol}</span>
                </div>
                <div class="info-row">
                    <span class="label">Packets:</span>
                    <span class="value">${alert.packets ? alert.packets.toLocaleString() : 'N/A'}</span>
                </div>
                <div class="info-row">
                    <span class="label">Bytes Transferred:</span>
                    <span class="value">${alert.bytesTransferred || 'N/A'}</span>
                </div>
                <div class="info-row">
                    <span class="label">Detection Method:</span>
                    <span class="value ${alert.method}">${alert.method.toUpperCase()}</span>
                </div>
                <div class="info-row">
                    <span class="label">Description:</span>
                    <span class="value">${alert.description}</span>
                </div>
            </div>
        </div>
    `;
    
    modal.classList.add('active');
}

function closeModal() {
    document.getElementById('alertModal').classList.remove('active');
}

function investigateAlert() {
    // prefer the alert currently shown in modal
    const id = window.currentModalAlertId || (sampleData.recentAlerts[0] && sampleData.recentAlerts[0].id);
    if (!id) {
        alert('No alert selected for investigation.');
        return;
    }

    const report = generateAlertReport(id);
    if (!report) {
        alert('Failed to generate report for this alert.');
        return;
    }

    // Simulate sending investigation data
    console.log('Investigating Alert:', report);

    // Show concise feedback to the user
    window.alert('Alert investigation initiated!\n\n' +
          'Report ID: ' + (report.reportId || 'N/A') + '\n' +
          'Risk Score: ' + (report.alert.riskScore || 'N/A') + '/100\n' +
          'Threat Level: ' + (report.alert.threatLevel || 'N/A') + '\n\n' +
          'Check console for full investigation details.');

    closeModal();
}

function viewAlert(alertId) {
    const alert = sampleData.recentAlerts.find(a => a.id === alertId);
    if (alert) {
        showAlertModal(alert);
    }
}

function dismissAlert(alertId) {
    if (confirm('Are you sure you want to dismiss this alert?')) {
        // Remove alert from UI
        const row = document.querySelector(`[onclick="viewAlert(${alertId})"]`).closest('tr');
        row.style.opacity = '0.5';
        setTimeout(() => row.remove(), 300);
    }
}

// Signature matching: attempt to match alerts against known signatures
function matchAlertToSignatures(alert) {
    if (!sampleData.signatures) return null;
    for (const sig of sampleData.signatures) {
        if (!sig.enabled) continue; // only active signatures
        const pattern = sig.pattern || '';
        let matched = false;
        try {
            const re = new RegExp(pattern, 'i');
            if ((alert.description && re.test(alert.description)) || (alert.title && re.test(alert.title)) || (alert.source && re.test(alert.source))) {
                matched = true;
            }
        } catch (e) {
            // fallback to substring
            const lowerPat = pattern.toLowerCase();
            if ((alert.description && alert.description.toLowerCase().includes(lowerPat)) || (alert.title && alert.title.toLowerCase().includes(lowerPat))) {
                matched = true;
            }
        }
        if (matched) return sig;
    }
    return null;
}

function applySignaturesToAlerts() {
    if (!sampleData.signatures || !sampleData.recentAlerts) return;
    // clear previous matches
    sampleData.recentAlerts.forEach(a => { delete a.matchedSignatureId; delete a.matchedSignatureName; });
    // run matching
    for (const alert of sampleData.recentAlerts) {
        const matched = matchAlertToSignatures(alert);
        if (matched) {
            alert.method = 'signature';
            alert.matchedSignatureId = matched.id;
            alert.matchedSignatureName = matched.name;
        }
    }
}

// New utility functions for enhanced functionality
function loadNetworkMetrics() {
    const metrics = sampleData.networkMetrics;
    
    // Log metrics for demonstration (can be displayed in a new tab)
    console.log('Network Metrics:', {
        'Packet Loss Rate': metrics.packetLossRate.toFixed(2) + '%',
        'Average Latency': metrics.avgLatency.toFixed(1) + 'ms',
        'CPU Usage': metrics.cpuUsage + '%',
        'Memory Usage': metrics.memoryUsage + '%',
        'Bandwidth Utilization': metrics.bandwidthUtilization + '%',
        'System Uptime': metrics.uptime + '%'
    });
}

function loadDetectionStats() {
    const stats = sampleData.detectionMethods;
    
    // Log detection method statistics
    console.log('Detection Methods Statistics:', {
        'Signature-Based': stats.signatureDetected + ' alerts',
        'Anomaly-Based': stats.anomalyDetected + ' alerts',
        'Hybrid Approach': stats.hybridApproach + ' alerts',
        'False Positives': stats.falsePositives
    });
}

// Normalize alert fields and compute severity if missing or invalid
function normalizeAlert(alert) {
    if (!alert || typeof alert !== 'object') return alert;
    if (!alert.source) alert.source = '0.0.0.0';
    if (!alert.destination) alert.destination = '0.0.0.0';

    const allowed = ['critical','high','medium','low'];
    if (!alert.severity || !allowed.includes(alert.severity)) {
        const p = Number(alert.packets) || 0;
        if (p > 50000) alert.severity = 'critical';
        else if (p > 5000) alert.severity = 'high';
        else if (p > 500) alert.severity = 'medium';
        else alert.severity = 'low';
    }

    if (!alert.time) alert.time = new Date().toLocaleTimeString();
    return alert;
}

// Populate Top Alerting IPs list (first 5) from recentAlerts
function populateTopIPs() {
    const container = document.getElementById('topIPsList');
    if (!container) return;
    const alerts = sampleData.recentAlerts || [];
    const counts = {};
    alerts.forEach(a => { const ip = a.source || '0.0.0.0'; counts[ip] = (counts[ip]||0) + 1; });
    const arr = Object.keys(counts).map(ip => ({ ip, count: counts[ip] }));
    arr.sort((a,b) => b.count - a.count);
    container.innerHTML = '';
    arr.slice(0,5).forEach(it => {
        const li = document.createElement('li');
        li.innerHTML = `<span class="ip-badge">${it.ip}</span><span class="ip-count">${it.count}</span>`;
        container.appendChild(li);
    });
}

function getDetailedAlertInfo(alertId) {
    const alert = sampleData.recentAlerts.find(a => a.id === alertId);
    if (!alert) return null;
    
    return {
        ...alert,
        timestamp: new Date().toLocaleString(),
        threatLevel: calculateThreatLevel(alert.severity),
        riskScore: generateRiskScore(alert),
        recommendedActions: getRecommendedActions(alert.method)
    };
}

function calculateThreatLevel(severity) {
    const levels = {
        critical: 'CRITICAL - Immediate Action Required',
        high: 'HIGH - Urgent Investigation Needed',
        medium: 'MEDIUM - Monitor Closely',
        low: 'LOW - Standard Review'
    };
    return levels[severity] || 'UNKNOWN';
}

function generateRiskScore(alert) {
    const baseScores = {
        critical: 90,
        high: 70,
        medium: 50,
        low: 30
    };
    
    let score = baseScores[alert.severity] || 50;
    
    // Adjust based on method
    if (alert.method === 'signature') {
        score += 10; // Signature matches are more reliable
    } else {
        score += 5; // Anomalies might be false positives
    }
    
    return Math.min(100, score);
}

function getRecommendedActions(method) {
    if (method === 'signature') {
        return [
            'Block IP address immediately',
            'Review firewall rules',
            'Update threat database',
            'Escalate to security team'
        ];
    } else {
        return [
            'Investigate anomaly pattern',
            'Check for false positives',
            'Analyze behavioral patterns',
            'Review system logs'
        ];
    }
}

function exportAlertsData() {
    const alertsData = sampleData.recentAlerts.map(alert => ({
        Time: alert.time,
        Severity: alert.severity,
        Title: alert.title,
        Source: alert.source,
        Destination: alert.destination,
        Protocol: alert.protocol,
        Method: alert.method,
        Country: alert.country,
        ASN: alert.asn,
        Packets: alert.packets,
        BytesTransferred: alert.bytesTransferred
    }));
    
    // Log export data (in production, this would download as CSV/JSON)
    console.log('Exporting alerts data:', alertsData);
    return alertsData;
}

function getGeoLocation(sourceIp) {
    // Simulated geolocation lookup
    const geoData = {
        '192.168.1.100': { country: 'Unknown', city: 'Local Network', lat: 0, lng: 0 },
        '203.0.113.45': { country: 'China', city: 'Beijing', lat: 39.9042, lng: 116.4074 },
        '198.51.100.23': { country: 'Russia', city: 'Moscow', lat: 55.7558, lng: 37.6173 },
        '192.168.1.150': { country: 'India', city: 'Bangalore', lat: 12.9716, lng: 77.5946 },
        '172.16.0.50': { country: 'Brazil', city: 'São Paulo', lat: -23.5505, lng: -46.6333 },
        '203.0.113.88': { country: 'North Korea', city: 'Pyongyang', lat: 39.0197, lng: 125.7581 }
    };
    
    return geoData[sourceIp] || { country: 'Unknown', city: 'Unknown', lat: 0, lng: 0 };
}

function generateAlertReport(alertId) {
    const alertInfo = getDetailedAlertInfo(alertId);
    if (!alertInfo) return null;
    
    const report = {
        reportId: 'REPORT-' + Date.now(),
        timestamp: alertInfo.timestamp,
        alert: {
            title: alertInfo.title,
            severity: alertInfo.severity,
            threatLevel: alertInfo.threatLevel,
            riskScore: alertInfo.riskScore
        },
        networkInfo: {
            sourceIP: alertInfo.source,
            destIP: alertInfo.destination,
            protocol: alertInfo.protocol,
            packetsCount: alertInfo.packets,
            bytesTransferred: alertInfo.bytesTransferred,
            geo: getGeoLocation(alertInfo.source)
        },
        detectionInfo: {
            method: alertInfo.method,
            description: alertInfo.description,
            recommendedActions: alertInfo.recommendedActions
        }
    };
    
    console.log('Generated Alert Report:', report);
    return report;
}

function updateAlertStats() {
    // Update alert count badge
    const alertCount = document.getElementById('alertCount');
    const totalAlerts = sampleData.recentAlerts.length;
    alertCount.textContent = totalAlerts;
    
    // Calculate alert breakdown by severity
    const severityCount = {
        critical: sampleData.recentAlerts.filter(a => a.severity === 'critical').length,
        high: sampleData.recentAlerts.filter(a => a.severity === 'high').length,
        medium: sampleData.recentAlerts.filter(a => a.severity === 'medium').length,
        low: sampleData.recentAlerts.filter(a => a.severity === 'low').length
    };
    
    return severityCount;
}

function updateStats() {
    // Randomly update stats to simulate live data
    const totalThreats = document.getElementById('totalThreats');
    const signatureAlerts = document.getElementById('signatureAlerts');
    const anomalyAlerts = document.getElementById('anomalyAlerts');
    const packetsProcessed = document.getElementById('packetsProcessed');
    
    const currentTotal = parseInt(totalThreats.textContent);
    const currentSignature = parseInt(signatureAlerts.textContent);
    const currentAnomaly = parseInt(anomalyAlerts.textContent);
    const currentPackets = parseInt(packetsProcessed.textContent.replace(/M|K|\./, '')) || 2;
    
    totalThreats.textContent = currentTotal + 1;
    
    if (Math.random() > 0.5) {
        signatureAlerts.textContent = currentSignature + 1;
    } else {
        anomalyAlerts.textContent = currentAnomaly + 1;
    }
    
    // Update packets processed
    const newPackets = currentPackets + parseFloat((Math.random() * 0.5).toFixed(1));
    packetsProcessed.textContent = newPackets.toFixed(1) + 'M';
    
    // Update alert count badge
    const alertCount = document.getElementById('alertCount');
    alertCount.textContent = parseInt(alertCount.textContent) + 1;
    
    // Update alert status statistics
    const severityStats = updateAlertStats();
    console.log('Updated Alert Statistics:', severityStats);
}

function startLiveUpdates() {
    // Update time every second
    setInterval(updateTime, 1000);
    
    // Update traffic stats every 5 seconds
    setInterval(() => {
        const normal = document.getElementById('normalTraffic');
        const suspicious = document.getElementById('suspiciousTraffic');
        const malicious = document.getElementById('maliciousTraffic');
        
        // Simulate small fluctuations
        const newNormal = Math.max(70, Math.min(95, 85 + (Math.random() * 10 - 5)));
        const newSuspicious = Math.max(3, Math.min(20, 12 + (Math.random() * 6 - 3)));
        const newMalicious = Math.max(1, Math.min(10, 3 + (Math.random() * 4 - 2)));
        
        const total = newNormal + newSuspicious + newMalicious;
        
        normal.textContent = Math.round((newNormal / total) * 100) + '%';
        suspicious.textContent = Math.round((newSuspicious / total) * 100) + '%';
        malicious.textContent = Math.round((newMalicious / total) * 100) + '%';
    }, 5000);

    // Auto-update stats every 10 seconds
    setInterval(() => {
        const cpuUsage = Math.random() * 80;
        const memoryUsage = Math.random() * 75;
        
        console.log('System Metrics Update:', {
            'CPU Usage': cpuUsage.toFixed(1) + '%',
            'Memory Usage': memoryUsage.toFixed(1) + '%',
            'Network Health': 'Good'
        });
    }, 10000);
}

function initializePacketFlow() {
    const container = document.getElementById('packetFlow');
    
    // Create initial packets
    for (let i = 0; i < 15; i++) {
        createPacket(container);
    }
    
    // Add new packet every 2 seconds
    setInterval(() => createPacket(container), 2000);
}

function createPacket(container) {
    const packet = document.createElement('div');
    packet.className = 'packet';
    
    // Randomly assign packet type
    const types = ['normal', 'suspicious', 'malicious'];
    const weights = [0.85, 0.12, 0.03];
    const random = Math.random();
    let type = 'normal';
    
    if (random < weights[0]) type = 'normal';
    else if (random < weights[0] + weights[1]) type = 'suspicious';
    else type = 'malicious';
    
    packet.classList.add(type);
    
    // Random start and end positions
    const startY = Math.random() * 180;
    const endY = Math.random() * 180;
    
    packet.style.setProperty('--start-y', startY + 'px');
    packet.style.setProperty('--end-y', endY + 'px');
    
    // Random animation duration
    const duration = 3 + Math.random() * 4;
    packet.style.animationDuration = duration + 's';
    
    container.appendChild(packet);
    
    // Remove packet after animation completes
    setTimeout(() => {
        if (packet.parentNode === container) {
            container.removeChild(packet);
        }
    }, duration * 1000);
}

// Export functions for global access
window.viewAlert = viewAlert;
window.dismissAlert = dismissAlert;
window.simulateAttack = simulateAttack;
window.exportAlertsData = exportAlertsData;
window.generateAlertReport = generateAlertReport;
window.getDetailedAlertInfo = getDetailedAlertInfo;
window.getGeoLocation = getGeoLocation;