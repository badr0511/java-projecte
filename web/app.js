// ============================================================
// AEGIS SOC Command Center - Vanilla JS Application
// ============================================================

(function() {
    'use strict';

    // ============================================================
    // STATE MANAGEMENT
    // ============================================================

    const state = {
        currentView: 'dashboard',
        sidebarOpen: true,
        ws: null,
        wsReconnectTimer: null,
        fimEvents: [],
        scanReport: null,
        rules: [],
        config: {}
    };

    // ============================================================
    // DOM REFERENCES
    // ============================================================

    const dom = {
        // Sidebar
        sidebar: null,
        sidebarToggle: null,
        navItems: null,
        // Views
        views: {},
        // Top bar
        pageTitle: null,
        pageSubtitle: null,
        wsStatus: null,
        // Dashboard
        statCards: {},
        // Log Analyzer
        logFileInput: null,
        logContent: null,
        analyzeBtn: null,
        analyzeResults: null,
        logNoResults: null,
        // FIM
        fimTargetDir: null,
        fimBaselineDir: null,
        fimBaselineName: null,
        fimCreateBaselineBtn: null,
        fimStartWatchBtn: null,
        fimStopWatchBtn: null,
        fimEventsTable: null,
        fimEventCount: null,
        // Rules
        rulesTable: null,
        ruleModal: null,
        ruleForm: null,
        // Reports
        exportFormat: null,
        exportBtn: null,
        // Modals
        folderDialogBtn: null,
        fileDialogBtn: null,
        toastContainer: null
    };

    // ============================================================
    // INITIALIZATION
    // ============================================================

    document.addEventListener('DOMContentLoaded', async () => {
        cacheDOM();
        bindEvents();
        await initWebSocket();
        await loadConfig();
        await loadDashboard();
        showView('dashboard');
        console.log('[AEGIS] Application initialized');
    });

    function cacheDOM() {
        dom.sidebar = document.getElementById('sidebar');
        dom.sidebarToggle = document.getElementById('sidebar-toggle');
        dom.navItems = document.querySelectorAll('[data-view]');
        dom.pageTitle = document.getElementById('pageTitle');
        dom.pageSubtitle = document.getElementById('pageSubtitle');
        dom.wsStatus = document.getElementById('wsStatus');

        // Views
        document.querySelectorAll('[data-view-id]').forEach(v => {
            dom.views[v.dataset.viewId] = v;
        });

        // Dashboard stats - use the actual IDs from index.html
        dom.statCards = {
            logsScanned: document.getElementById('stat-logs-scanned'),
            threatsFound: document.getElementById('stat-threats-found'),
            fimEvents: document.getElementById('stat-fim-events'),
            uptime: document.getElementById('stat-uptime')
        };

        // Log Analyzer
        dom.logFileInput = document.getElementById('log-file-input');
        dom.logContent = document.getElementById('logContent');
        dom.analyzeBtn = document.getElementById('btn-analyze-logs');
        dom.logResultsTable = document.getElementById('log-results-table');
        dom.logResultsSummary = document.getElementById('log-results-summary');
        dom.logNoResults = document.getElementById('log-no-results');
        dom.logMinSeverity = document.getElementById('log-min-severity');
        dom.logMaxLines = document.getElementById('log-max-lines');
        dom.logSearchInput = document.getElementById('log-search');

        // FIM
        dom.fimTargetDir = document.getElementById('fim-target-dir');
        dom.fimBaselineDir = document.getElementById('fim-baseline-file');
        dom.fimBaselineName = document.getElementById('fimBaselineName');
        dom.fimCreateBaselineBtn = document.getElementById('btn-create-baseline');
        dom.fimStartWatchBtn = document.getElementById('btn-start-watcher');
        dom.fimStopWatchBtn = document.getElementById('btn-stop-watcher');
        dom.fimEventsTable = document.getElementById('fim-changes-table');
        dom.fimEventCount = document.getElementById('fimEventCount');

        // Rules
        dom.rulesTable = document.getElementById('rules-table');
        dom.ruleModal = document.getElementById('rule-modal');
        dom.ruleForm = document.getElementById('rule-form');

        // Reports
        dom.exportFormat = document.getElementById('report-format');
        dom.exportBtn = document.getElementById('btn-generate-report');

        // Dialogs
        dom.folderDialogBtn = document.getElementById('folderDialogBtn');
        dom.fileDialogBtn = document.getElementById('fileDialogBtn');

        // Toast container
        dom.toastContainer = document.getElementById('toast-container');
    }

    function bindEvents() {
        // Sidebar toggle
        dom.sidebarToggle?.addEventListener('click', toggleSidebar);

        // Navigation
        dom.navItems.forEach(item => {
            item.addEventListener('click', (e) => {
                e.preventDefault();
                const view = item.dataset.view;
                if (view) showView(view);
            });
        });

        // View All buttons - switch to corresponding main view + update header
        document.getElementById('view-all-logs')?.addEventListener('click', () => {
            showView('logs');
            dom.pageTitle.textContent = 'Log Analyzer';
            dom.pageSubtitle.textContent = 'Analyze logs for threats and anomalies';
        });

        document.getElementById('view-all-fim')?.addEventListener('click', () => {
            showView('fim');
            dom.pageTitle.textContent = 'File Integrity Monitor';
            dom.pageSubtitle.textContent = 'Monitor file system changes in real-time';
        });

        // Log Analyzer
        document.getElementById('btn-browse-log')?.addEventListener('click', () => openDialog('file'));
        document.getElementById('btn-analyze-logs')?.addEventListener('click', analyzeLog);
        document.getElementById('btn-clear-logs')?.addEventListener('click', clearLogResults);
        document.getElementById('log-file-input')?.addEventListener('change', handleLogFileSelect);
        document.getElementById('log-min-severity')?.addEventListener('change', applyLogFilters);
        document.getElementById('log-max-lines')?.addEventListener('change', applyLogFilters);
        document.getElementById('log-search')?.addEventListener('input', applyLogFilters);
        document.getElementById('btn-load-demo-logs')?.addEventListener('click', loadDemoLogs);

        // FIM
        document.getElementById('btn-browse-target')?.addEventListener('click', () => openDialog('folder'));
        document.getElementById('btn-browse-baseline')?.addEventListener('click', () => openDialog('file'));
        document.getElementById('btn-create-baseline')?.addEventListener('click', createBaseline);
        document.getElementById('btn-scan-fim')?.addEventListener('click', scanFIM);
        document.getElementById('btn-start-watcher')?.addEventListener('click', startWatch);
        document.getElementById('btn-stop-watcher')?.addEventListener('click', stopWatch);

        // Rules
        document.getElementById('btn-add-rule')?.addEventListener('click', () => openRuleModal());
        document.getElementById('rules-table')?.addEventListener('click', handleRulesAction);
        document.getElementById('rule-form')?.addEventListener('submit', saveRule);
        document.getElementById('modal-close')?.addEventListener('click', closeModals);
        document.getElementById('modal-cancel')?.addEventListener('click', closeModals);

        // Reports
        document.getElementById('btn-browse-report-dir')?.addEventListener('click', () => openDialog('folder'));
        document.getElementById('btn-generate-report')?.addEventListener('click', exportReport);

        // Dialogs
        dom.folderDialogBtn?.addEventListener('click', () => openDialog('folder'));
        dom.fileDialogBtn?.addEventListener('click', () => openDialog('file'));

        // Modal close
        document.querySelectorAll('[data-modal-close]').forEach(btn => {
            btn.addEventListener('click', closeModals);
        });

        // Click outside modal to close
        document.querySelectorAll('.modal-overlay').forEach(overlay => {
            overlay.addEventListener('click', (e) => {
                if (e.target === overlay) closeModals();
            });
        });
    }

    // ============================================================
    // WEBSOCKET
    // ============================================================

    async function initWebSocket() {
        const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
        const wsUrl = `${protocol}//${window.location.host}/api/fim/events/stream`;

        try {
            state.ws = new WebSocket(wsUrl);
            state.ws.onopen = () => updateWSStatus('connected');
            state.ws.onmessage = (event) => handleWSMessage(event.data);
            state.ws.onclose = () => {
                updateWSStatus('disconnected');
                scheduleReconnect();
            };
            state.ws.onerror = () => updateWSStatus('error');
        } catch (e) {
            console.error('[WS] Failed to connect:', e);
            updateWSStatus('error');
            scheduleReconnect();
        }
    }

    function scheduleReconnect() {
        if (state.wsReconnectTimer) clearTimeout(state.wsReconnectTimer);
        state.wsReconnectTimer = setTimeout(initWebSocket, 5000);
    }

    function updateWSStatus(status) {
        const dot = dom.wsStatus?.querySelector('.ws-dot');
        const text = dom.wsStatus?.querySelector('.ws-text');
        if (dot) {
            dot.className = 'ws-dot ' + status;
        }
        if (text) {
            text.textContent = status.charAt(0).toUpperCase() + status.slice(1);
        }
    }

    function handleWSMessage(data) {
        try {
            const msg = JSON.parse(data);
            if (msg.events && Array.isArray(msg.events)) {
                msg.events.forEach(event => {
                    state.fimEvents.unshift(event);
                    if (state.fimEvents.length > 1000) state.fimEvents.pop();
                });
                if (state.currentView === 'fim') renderFIMEvents();
                updateStatCard('fimEvents', state.fimEvents.length);
            }
        } catch (e) {
            console.error('[WS] Parse error:', e);
        }
    }

    // ============================================================
    // VIEW MANAGEMENT
    // ============================================================

    function showView(viewId) {
        // Update nav
        dom.navItems.forEach(item => {
            item.classList.toggle('active', item.dataset.view === viewId);
        });

        // Hide all views by removing 'active' class
        Object.values(dom.views).forEach(v => {
            v.classList.remove('active');
        });
        // Show target view by adding 'active' class
        const targetView = dom.views[viewId];
        if (targetView) {
            targetView.classList.add('active');
        }

        state.currentView = viewId;

        // Update page title
        const titles = {
            dashboard: { title: 'Command Dashboard', subtitle: 'Real-time security posture overview' },
            logs: { title: 'Log Analyzer', subtitle: 'Analyze logs for threats and anomalies' },
            fim: { title: 'File Integrity Monitor', subtitle: 'Monitor file system changes in real-time' },
            rules: { title: 'Regex Rules Engine', subtitle: 'Manage threat detection patterns' },
            reports: { title: 'Reports & Export', subtitle: 'Generate and export security reports' }
        };
        const t = titles[viewId] || titles.dashboard;
        dom.pageTitle.textContent = t.title;
        dom.pageSubtitle.textContent = t.subtitle;

        // Load view-specific data
        switch (viewId) {
            case 'dashboard': loadDashboard(); break;
            case 'logs': loadLogAnalyzer(); break;
            case 'fim': loadFIM(); break;
            case 'rules': loadRules(); break;
            case 'reports': loadReports(); break;
        }
    }

    function toggleSidebar() {
        state.sidebarOpen = !state.sidebarOpen;
        dom.sidebar.classList.toggle('collapsed', !state.sidebarOpen);
        dom.sidebarToggle.setAttribute('aria-expanded', state.sidebarOpen);
    }

    // ============================================================
    // API HELPERS
    // ============================================================

    async function api(path, options = {}) {
        const defaults = {
            headers: { 'Content-Type': 'application/json' },
            credentials: 'same-origin'
        };
        const res = await fetch(path, { ...defaults, ...options });
        if (!res.ok) {
            const err = await res.json().catch(() => ({ message: res.statusText }));
            throw new Error(err.message || `HTTP ${res.status}`);
        }
        return res.json();
    }

    // ============================================================
    // DASHBOARD
    // ============================================================

    async function loadDashboard() {
        try {
            const data = await api('/api/dashboard');
            updateStatCard('logsScanned', data.logsScanned || 0);
            updateStatCard('threatsFound', data.threatsFound || 0);
            updateStatCard('fimEvents', data.fimEventsQueued || 0);
            updateStatCard('uptime', formatUptime(data.uptimeMs || 0));

            // Render charts
            renderCategoryChart(data.threatsByCategory || []);
            renderTimelineChart(data.threatsByHour || []);

            // Update recent scans
            renderRecentScans(data.recentScans || []);

            // Sync top-right Connected/Disconnected badge based on dashboard success
            const statusEl = dom.systemStatus;
            if (data.connected) {
                statusEl.textContent = 'Connected';
                statusEl.className = 'status-badge connected';
            } else {
                statusEl.textContent = 'Disconnected';
                statusEl.className = 'status-badge disconnected';
            }
        } catch (e) {
            console.error('[Dashboard] Load error:', e);
            showToast('Failed to load dashboard', 'error');
            // Ensure badge shows Disconnected on error
            const statusEl = dom.systemStatus;
            if (statusEl) {
                statusEl.textContent = 'Disconnected';
                statusEl.className = 'status-badge disconnected';
            }
        }
    }

    function updateStatCard(id, value) {
        const el = dom.statCards[id];
        if (el) {
            // Animate number change
            el.textContent = typeof value === 'number' ? value.toLocaleString() : value;
        }
    }

    function formatUptime(ms) {
        const s = Math.floor(ms / 1000);
        const h = Math.floor(s / 3600);
        const m = Math.floor((s % 3600) / 60);
        return `${h}h ${m}m`;
    }

    // ============================================================
    // CHART RENDERING
    // ============================================================

    function renderCategoryChart(data) {
        const canvas = document.getElementById('chart-categories');
        const ctx = canvas.getContext('2d');
        const total = data.reduce((sum, item) => sum + (item.count || 0), 0);

        // Clear canvas
        ctx.clearRect(0, 0, canvas.width, canvas.height);

        if (total === 0 || data.length === 0) {
            // Render empty state - use actual colors since CSS variables don't work in canvas
            ctx.fillStyle = '#6b7280'; // gray-500
            ctx.font = 'bold 14px system-ui';
            ctx.textAlign = 'center';
            ctx.textBaseline = 'middle';
            ctx.fillText('No threat data', canvas.width / 2, canvas.height / 2);
            ctx.fillText('Load a log to analyze', canvas.width / 2, canvas.height / 2 + 16);
            return;
        }

        // Simple bar chart
        const barWidth = (canvas.width - 40) / data.length;
        const maxCount = Math.max(...data.map(item => item.count || 1));
        const scale = (canvas.height - 40) / maxCount;

        data.forEach((item, i) => {
            const x = 20 + i * barWidth + barWidth / 2;
            const y = canvas.height - (item.count || 0) * scale - 20;
            const h = (item.count || 0) * scale;

            ctx.fillStyle = item.severity === 'critical' ? '#dc2626' : // accent-crimson
                           item.severity === 'high' ? '#f59e0b' : // accent-amber
                           item.severity === 'medium' ? '#10b981' : // accent-emerald
                           '#06b6d4'; // accent-cyan
            ctx.fillRect(x - barWidth / 4, y, barWidth / 2, h);

            // Label
            ctx.fillStyle = '#f3f4f6'; // text-primary
            ctx.font = '10px system-ui';
            ctx.textAlign = 'center';
            ctx.textBaseline = 'bottom';
            ctx.fillText(item.name || 'Unnamed', x, canvas.height - 10);
        });
    }

    function renderTimelineChart(data) {
        const canvas = document.getElementById('chart-timeline');
        const ctx = canvas.getContext('2d');
        const total = data.reduce((sum, item) => sum + (item.count || 0), 0);

        // Clear canvas
        ctx.clearRect(0, 0, canvas.width, canvas.height);

        if (total === 0 || data.length === 0) {
            // Render empty state - use actual colors since CSS variables don't work in canvas
            ctx.fillStyle = '#6b7280'; // gray-500
            ctx.font = 'bold 14px system-ui';
            ctx.textAlign = 'center';
            ctx.textBaseline = 'middle';
            ctx.fillText('No threat data', canvas.width / 2, canvas.height / 2);
            ctx.fillText('Load a log to analyze', canvas.width / 2, canvas.height / 2 + 16);
            return;
        }

        // Simple line chart
        ctx.strokeStyle = '#06b6d4'; // accent-cyan
        ctx.lineWidth = 2;
        ctx.beginPath();

        const points = data.map((item, i) => {
            const x = 20 + (i / Math.max(1, data.length - 1)) * (canvas.width - 40);
            const y = canvas.height - 20 - (item.count || 0) * (canvas.height - 40) / Math.max(1, total);
            return { x, y };
        });

        if (points.length > 0) {
            ctx.moveTo(points[0].x, points[0].y);
            for (let i = 1; i < points.length; i++) {
                ctx.lineTo(points[i].x, points[i].y);
            }
            ctx.stroke();

            // Fill area
            ctx.fillStyle = 'rgba(6, 182, 212, 0.15)';
            ctx.lineTo(points[points.length - 1].x, canvas.height - 20);
            ctx.lineTo(points[0].x, canvas.height - 20);
            ctx.closePath();
            ctx.fill();
        }

        // Draw labels
        ctx.fillStyle = '#f3f4f6'; // text-primary
        ctx.font = '10px system-ui';
        ctx.textAlign = 'center';
        ctx.textBaseline = 'bottom';
        data.forEach((item, i) => {
            const x = 20 + (i / Math.max(1, data.length - 1)) * (canvas.width - 40);
            ctx.fillText(item.name || 'Unnamed', x, canvas.height - 8);
        });
    }

    function renderRecentScans(scans) {
        const container = document.getElementById('recentScans');
        if (!container) return;
        if (!scans.length) {
            container.innerHTML = '<div class="empty-state">No recent scans</div>';
            return;
        }
        container.innerHTML = scans.map(s => `
            <div class="scan-item">
                <span class="scan-name">${escapeHtml(s.name || 'Unknown')}</span>
                <span class="scan-time">${formatTime(s.time)}</span>
                <span class="scan-threats">${s.threats || 0} threats</span>
            </div>
        `).join('');
    }

    // ============================================================
    // LOG ANALYZER
    // ============================================================

    async function loadLogAnalyzer() {
        // Nothing to load initially
    }

    function handleLogFileSelect(e) {
        const file = e.target.files[0];
        if (!file) return;
        const reader = new FileReader();
        reader.onload = (evt) => {
            dom.logContent.value = evt.target.result;
        };
        reader.readAsText(file);
    }

    async function analyzeLog() {
        const content = dom.logContent.value.trim();
        const filePath = dom.logFileInput.value; // This is fake path, we'll use content

        if (!content && !filePath) {
            showToast('Please provide log content or select a file', 'warning');
            return;
        }

        dom.analyzeBtn.disabled = true;
        dom.analyzeBtn.innerHTML = '<span class="spinner"></span> Analyzing...';

        try {
            const data = await api('/api/logs/analyze', {
                method: 'POST',
                body: JSON.stringify({ content })
            });
            state.scanReport = data;
            renderAnalysisResults(data);
            showToast('Analysis complete', 'success');
        } catch (e) {
            showToast('Analysis failed: ' + e.message, 'error');
        } finally {
            dom.analyzeBtn.disabled = false;
            dom.analyzeBtn.innerHTML = '<svg class="icon" viewBox="0 0 24 24"><path d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm-2 15l-5-5 1.41-1.41L10 14.17l7.59-7.59L19 8l-9 9z"/></svg> Analyze';
        }
    }

    function clearLogResults() {
        dom.logContent.value = '';
        dom.logFileInput.value = '';
        if (dom.logResultsTable) dom.logResultsTable.style.display = 'none';
        if (dom.logResultsSummary) dom.logResultsSummary.style.display = 'none';
        if (dom.logNoResults) dom.logNoResults.style.display = '';
        showToast('Log results cleared', 'info');
    }

    function loadDemoLogs() {
        try {
            fetch('/api/logs/demo', {
                method: 'POST',
                credentials: 'same-origin'
            }).then(res => {
                if (!res.ok) {
                    return res.text().then(text => { throw new Error(text || `HTTP ${res.status}`); });
                }
                return res.json();
            }).then(data => {
                state.scanReport = {
                    scanId: data.scanId,
                    timestamp: data.timestamp,
                    threats: [],
                    summary: {
                        critical: data.criticalCount,
                        high: data.highCount,
                        medium: data.mediumCount,
                        low: data.lowCount
                    },
                    logSummary: {
                        totalLinesAnalyzed: data.totalLines,
                        suspiciousLinesCount: data.threats,
                        threatPercentage: 0.254,
                        criticalThreats: data.criticalCount,
                        highThreats: data.highCount,
                        mediumThreats: data.mediumCount,
                        lowThreats: data.lowCount,
                        infoThreats: 0,
                        analysisDurationMs: 45000
                    },
                    suspiciousEntries: [],
                    integrityChanges: []
                };
                renderAnalysisResults(state.scanReport);
                showToast('Demo logs loaded', 'success');
            }).catch(e => {
                showToast('Failed to load demo logs: ' + e.message, 'error');
            });
        } catch (e) {
            showToast('Failed to load demo logs: ' + e.message, 'error');
        }
    }

    function applyLogFilters() {
        const severity = dom.logMinSeverity?.value || 'MEDIUM';
        const maxLines = parseInt(dom.logMaxLines?.value || '10000');
        const search = (dom.logSearchInput?.value || '').toLowerCase();
        renderAnalysisResults(state.scanReport, severity, maxLines, search);
    }

    function renderAnalysisResults(report, severity = 'MEDIUM', maxLines = 10000, search = '') {
        const table = dom.logResultsTable;
        const summary = dom.logResultsSummary;
        const noResults = dom.logNoResults;
        if (!table || !summary || !noResults) return;

        const threats = report?.threats || [];

        // Filter threats by severity
        const severityOrder = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };
        const filteredThreats = threats.filter(t => {
            const tSeverity = (t.severity || 'MEDIUM').toUpperCase();
            return severityOrder[tSeverity] <= severityOrder[severity.toUpperCase()];
        });

        // Filter by search term
        if (search) {
            const searchLower = search.toLowerCase();
            const matchingThreats = [];
            for (const t of filteredThreats) {
                const msgLower = (t.message || '').toLowerCase();
                if (msgLower.includes(searchLower)) {
                    matchingThreats.push(t);
                }
            }
            filteredThreats = matchingThreats;
        }

        // Apply max lines
        const displayedThreats = filteredThreats.slice(0, maxLines);

        if (displayedThreats.length === 0) {
            table.style.display = 'none';
            summary.style.display = 'none';
            noResults.style.display = '';
            return;
        }

        // Show table and summary, hide empty state
        table.style.display = '';
        summary.style.display = '';
        noResults.style.display = 'none';

        // Update summary
        summary.innerHTML = `
            <span class="badge" id="result-total">${displayedThreats.length}</span> entries, 
            <span class="badge critical" id="result-critical">${displayedThreats.filter(t => (t.severity || '').toUpperCase() === 'CRITICAL').length}</span> critical,
            <span class="badge high" id="result-high">${displayedThreats.filter(t => (t.severity || '').toUpperCase() === 'HIGH').length}</span> high,
            <span class="badge medium" id="result-medium">${displayedThreats.filter(t => (t.severity || '').toUpperCase() === 'MEDIUM').length}</span> medium
        `;

        // Render table
        const tbody = table.querySelector('tbody');
        if (!tbody) return;

        tbody.innerHTML = displayedThreats.map((t, i) => `
            <tr>
                <td>${i + 1}</td>
                <td>${t.timestamp || ''}</td>
                <td><span class="badge ${(t.severity || 'LOW').toLowerCase()}">${t.severity || 'LOW'}</span></td>
                <td>${t.rule || 'N/A'}</td>
                <td>${t.ruleName || ''}</td>
                <td>${t.message ? t.message.substring(0, 100) + (t.message.length > 100 ? '…' : '') : ''}</td>
            </tr>
        `).join('');
    }

    // ============================================================
    // FIM
    // ============================================================

    async function loadFIM() {
        try {
            const data = await api('/api/fim/baseline');
            dom.fimTargetDir.value = data.baselineDir || '';
            dom.fimBaselineDir.value = data.baselineDir || '';
            renderFIMEvents();
        } catch (e) {
            console.error('[FIM] Load error:', e);
        }
    }

    async function createBaseline() {
        const targetDir = dom.fimTargetDir.value.trim();
        const baselineName = dom.fimBaselineName.value.trim();

        if (!targetDir) {
            showToast('Please select a target directory', 'warning');
            return;
        }

        dom.fimCreateBaselineBtn.disabled = true;
        dom.fimCreateBaselineBtn.innerHTML = '<span class="spinner"></span> Creating...';

        try {
            const data = await api('/api/fim/baseline', {
                method: 'POST',
                body: JSON.stringify({ targetDir, baselineName })
            });
            showToast(`Baseline created: ${data.fileCount} files`, 'success');
            dom.fimBaselineName.value = '';
        } catch (e) {
            showToast('Failed to create baseline: ' + e.message, 'error');
        } finally {
            dom.fimCreateBaselineBtn.disabled = false;
            dom.fimCreateBaselineBtn.textContent = 'Create Baseline';
        }
    }

    async function startWatch() {
        const targetDir = dom.fimTargetDir.value.trim();
        if (!targetDir) {
            showToast('Please select a target directory', 'warning');
            return;
        }

        try {
            await api('/api/fim/monitor/start', {
                method: 'POST',
                body: JSON.stringify({ targetDir })
            });
            dom.fimStartWatchBtn.disabled = true;
            dom.fimStopWatchBtn.disabled = false;
            showToast('Real-time monitoring started', 'success');
        } catch (e) {
            showToast('Failed to start monitoring: ' + e.message, 'error');
        }
    }

    async function stopWatch() {
        try {
            await api('/api/fim/monitor/stop', {
                method: 'POST'
            });
            dom.fimStartWatchBtn.disabled = false;
            dom.fimStopWatchBtn.disabled = true;
            showToast('Monitoring stopped', 'info');
        } catch (e) {
            showToast('Failed to stop monitoring: ' + e.message, 'error');
        }
    }

    async function scanFIM() {
        const targetDir = dom.fimTargetDir.value.trim();
        const baselineFile = dom.fimBaselineDir.value.trim();

        if (!targetDir || !baselineFile) {
            showToast('Please select both target directory and baseline file', 'warning');
            return;
        }

        try {
            const data = await api('/api/fim/scan', {
                method: 'POST',
                body: JSON.stringify({ targetDir, baselineFile })
            });
            showToast(`Scan completed: ${data.summary?.added || 0} added, ${data.summary?.modified || 0} modified, ${data.summary?.deleted || 0} deleted`, 'success');
            // Refresh events to show scan results
            renderFIMEvents();
        } catch (e) {
            showToast('Scan failed: ' + e.message, 'error');
        }
    }

    function renderFIMEvents() {
        const tbody = dom.fimEventsTable?.querySelector('tbody');
        if (!tbody) return;

        const events = state.fimEvents.slice(0, 100);
        if (!events.length) {
            tbody.innerHTML = '<tr><td colspan="5" class="empty-cell">No events yet. Start monitoring to see changes.</td></tr>';
            return;
        }

        tbody.innerHTML = events.map(e => `
            <tr class="fim-event severity-${(e.severity || 'low').toLowerCase()}">
                <td>${formatTime(e.timestamp)}</td>
                <td><span class="badge badge-${(e.type || 'modified').toLowerCase()}">${e.type || 'MODIFIED'}</span></td>
                <td>${escapeHtml(e.path || '')}</td>
                <td>${escapeHtml(e.details || '')}</td>
                <td><span class="badge badge-${(e.severity || 'low').toLowerCase()}">${(e.severity || 'LOW').toUpperCase()}</span></td>
            </tr>
        `).join('');

        if (dom.fimEventCount) {
            dom.fimEventCount.textContent = `${state.fimEvents.length} events`;
        }
    }

    // ============================================================
    // RULES ENGINE
    // ============================================================

    async function loadRules() {
        try {
            const data = await api('/api/rules');
            state.rules = data.rules || [];
            state.config.minSeverity = data.minSeverity;
            state.config.enabledCount = data.enabledCount;
            renderRules();
        } catch (e) {
            console.error('[Rules] Load error:', e);
            showToast('Failed to load rules', 'error');
        }
    }

    function renderRules() {
        const tbody = dom.rulesTable?.querySelector('tbody');
        if (!tbody) return;

        tbody.innerHTML = state.rules.map(rule => `
            <tr data-rule-id="${escapeHtml(rule.id)}">
                <td><input type="checkbox" ${rule.enabled ? 'checked' : ''} onchange="app.toggleRule('${escapeHtml(rule.id)}', this.checked)"></td>
                <td>${escapeHtml(rule.name)}</td>
                <td><code class="pattern">${escapeHtml(rule.pattern).substring(0, 60)}...</code></td>
                <td><span class="badge badge-${(rule.severity || 'LOW').toLowerCase()}">${rule.severity}</span></td>
                <td>${escapeHtml(rule.category)}</td>
                <td>
                    <button class="btn-icon" onclick="app.editRule('${escapeHtml(rule.id)}')" title="Edit">
                        <svg viewBox="0 0 24 24"><path d="M3 17.25V21h3.75L17.81 9.94l-3.75-3.75L3 17.25zM20.71 7.04a.996.996 0 000-1.41l-2.34-2.34a.996.996 0 00-1.41 0l-1.83 1.83 3.75 3.75 1.83-1.83z"/></svg>
                    </button>
                    <button class="btn-icon danger" onclick="app.deleteRule('${escapeHtml(rule.id)}')" title="Delete">
                        <svg viewBox="0 0 24 24"><path d="M6 19a2 2 0 002 2h8a2 2 0 002-2V7H6v12zM19 4h-3.5l-1-1h-5l-1 1H5v2h14V4z"/></svg>
                    </button>
                </td>
            </tr>
        `).join('');
    }

    function handleRulesAction(e) {
        const btn = e.target.closest('button');
        if (!btn) return;
        // Actions handled via onclick in renderRules
    }

    async function toggleRule(id, enabled) {
        try {
            await api('/api/rules/toggle', {
                method: 'POST',
                body: JSON.stringify({ id, enabled })
            });
            showToast(`Rule ${enabled ? 'enabled' : 'disabled'}`, 'success');
        } catch (e) {
            showToast('Failed to update rule: ' + e.message, 'error');
            loadRules(); // Revert
        }
    }

    function editRule(id) {
        const rule = state.rules.find(r => r.id === id);
        if (!rule) return;
        openRuleModal(rule);
    }

    function deleteRule(id) {
        if (!confirm('Delete this rule?')) return;
        api('/api/rules', {
            method: 'DELETE',
            body: JSON.stringify({ id })
        }).then(() => {
            showToast('Rule deleted', 'success');
            loadRules();
        }).catch(e => showToast('Failed to delete: ' + e.message, 'error'));
    }

    function openRuleModal(rule = null) {
        const modal = dom.ruleModal;
        const form = dom.ruleForm;
        if (!modal || !form) return;

        form.reset();
        if (rule) {
            form.dataset.ruleId = rule.id;
            form.querySelector('[name="id"]').value = rule.id;
            form.querySelector('[name="id"]').disabled = true;
            form.querySelector('[name="name"]').value = rule.name;
            form.querySelector('[name="pattern"]').value = rule.pattern;
            form.querySelector('[name="severity"]').value = rule.severity;
            form.querySelector('[name="category"]').value = rule.category;
            form.querySelector('[name="description"]').value = rule.description || '';
            modal.querySelector('.modal-title').textContent = 'Edit Rule';
        } else {
            delete form.dataset.ruleId;
            form.querySelector('[name="id"]').disabled = false;
            modal.querySelector('.modal-title').textContent = 'Create Rule';
        }
        modal.classList.remove('hidden');
        form.querySelector('[name="name"]').focus();
    }

    function closeModals() {
        document.querySelectorAll('.modal-overlay').forEach(m => m.classList.add('hidden'));
    }

    async function saveRule(e) {
        e.preventDefault();
        const form = e.target;
        const formData = new FormData(form);
        const data = Object.fromEntries(formData);

        try {
            const isEdit = !!form.dataset.ruleId;
            await api('/api/rules', {
                method: isEdit ? 'PUT' : 'POST',
                body: JSON.stringify(data)
            });
            showToast(isEdit ? 'Rule updated' : 'Rule created', 'success');
            closeModals();
            loadRules();
        } catch (err) {
            showToast('Failed to save rule: ' + err.message, 'error');
        }
    }

    // ============================================================
    // REPORTS
    // ============================================================

    async function loadReports() {
        // Load recent reports list if needed
    }

    async function exportReport() {
        const format = dom.exportFormat?.value || 'json';
        if (!state.scanReport) {
            showToast('No analysis report to export. Run an analysis first.', 'warning');
            return;
        }

        dom.exportBtn.disabled = true;
        dom.exportBtn.innerHTML = '<span class="spinner"></span> Exporting...';

        try {
            // Request the report export - backend returns the file with download headers
            const res = await fetch(`/api/export?format=${format}`, {
                method: 'GET',
                credentials: 'same-origin'
            });
            if (!res.ok) {
                const err = await res.text().catch(() => ({ message: res.statusText }));
                throw new Error(err.message || `HTTP ${res.status}`);
            }
            
            // Trigger browser download from the response file
            const contentType = res.headers.get('content-type') || 'application/octet-stream';
            const filename = res.headers.get('content-disposition')?.replace(/.*filename[^;=]*= *["']?([^"']+)["']?/, '$1') || `report.${format}`;
            
            // If no filename in header, use a default
            if (!filename.includes('.')) {
                filename = `scan-report_${new Date().toISOString().slice(0,10)}_${Date.now()}.${format}`;
            }
            
            // Clone the response and create a download
            const blob = await res.blob();
            const url = window.URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = filename;
            document.body.appendChild(a);
            a.click();
            window.URL.revokeObjectURL(url);
            document.body.removeChild(a);
            
            showToast(`Report exported: ${filename}`, 'success');
        } catch (e) {
            showToast('Failed to export report: ' + e.message, 'error');
        } finally {
            dom.exportBtn.disabled = false;
            dom.exportBtn.textContent = 'Export Report';
        }
    }

    // ============================================================
    // NATIVE DIALOGS
    // ============================================================

    async function openDialog(type) {
        try {
            const res = await fetch(`/api/dialog/${type}`, { method: 'GET', credentials: 'same-origin' });
            if (!res.ok) {
                const err = await res.text().catch(() => ({ message: res.statusText }));
                throw new Error(err.message || `HTTP ${res.status}`);
            }
            const data = await res.json();
            if (data.path) {
                if (type === 'folder') {
                    dom.fimTargetDir.value = data.path;
                    dom.fimBaselineDir.value = data.path + '\\baseline.json';
                } else if (type === 'file') {
                    // Set the log file input path
                    if (dom.logFileInput) {
                        dom.logFileInput.value = data.path;
                    }
                    // Auto-analyze the selected file
                    const content = await api('/api/logs/analyze', {
                        method: 'POST',
                        body: JSON.stringify({ filePath: data.path })
                    });
                    state.scanReport = content;
                    renderAnalysisResults(content);
                    showToast('File analyzed: ' + data.path, 'success');
                }
            }
        } catch (e) {
            console.error('[Dialog] Error:', e);
            showToast('Dialog error: ' + e.message, 'error');
        }
    }

    // ============================================================
    // UTILITIES
    // ============================================================

    function showToast(message, type = 'info') {
        const container = dom.toastContainer;
        if (!container) return;

        const toast = document.createElement('div');
        toast.className = `toast toast-${type}`;
        toast.innerHTML = `
            <span class="toast-icon">${getToastIcon(type)}</span>
            <span class="toast-message">${escapeHtml(message)}</span>
            <button class="toast-close" onclick="this.parentElement.remove()">
                <svg viewBox="0 0 24 24"><path d="M19 6.41L17.59 5 12 10.59 6.41 5 5 6.41 10.59 12 5 17.59 6.41 19 12 13.41 17.59 19 19 17.59 13.41 12z"/></svg>
            </button>
        `;
        container.appendChild(toast);

        // Auto-remove
        setTimeout(() => toast.remove(), 5000);
    }

    function getToastIcon(type) {
        const icons = {
            success: '<svg viewBox="0 0 24 24"><path d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm-2 15l-5-5 1.41-1.41L10 14.17l7.59-7.59L19 8l-9 9z"/></svg>',
            error: '<svg viewBox="0 0 24 24"><path d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm1 15h-2v-2h2v2zm0-4h-2V7h2v6z"/></svg>',
            warning: '<svg viewBox="0 0 24 24"><path d="M1 21h22L12 2 1 21zm12-3h-2v-2h2v2zm0-4h-2v-4h2v4z"/></svg>',
            info: '<svg viewBox="0 0 24 24"><path d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm1 17h-2v-2h2v2zm0-4h-2V7h2v6z"/></svg>'
        };
        return icons[type] || icons.info;
    }

    function escapeHtml(text) {
        if (!text) return '';
        const div = document.createElement('div');
        div.textContent = text;
        return div.innerHTML;
    }

    function formatTime(isoString) {
        if (!isoString) return '-';
        try {
            const date = new Date(isoString);
            return date.toLocaleTimeString() + ' ' + date.toLocaleDateString();
        } catch {
            return isoString;
        }
    }

    // ============================================================
    // CONFIG
    // ============================================================

    async function loadConfig() {
        try {
            const data = await api('/api/config');
            state.config = data;
        } catch (e) {
            console.error('[Config] Load error:', e);
        }
    }

    // ============================================================
    // PUBLIC API
    // ============================================================

    window.app = {
        showView,
        toggleSidebar,
        analyzeLog,
        createBaseline,
        startWatch,
        stopWatch,
        scanFIM,
        toggleRule,
        editRule,
        deleteRule,
        openRuleModal,
        closeModals,
        exportReport,
        openDialog,
        clearLogResults
    };

})();