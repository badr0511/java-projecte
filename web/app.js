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
        pollTimer: null,
        fimEvents: [],
        scanReport: null,
        rules: [],
        editingRuleId: null,
        watcherRunning: false
    };

    // ============================================================
    // DOM REFERENCES
    // ============================================================

    const dom = {
        sidebar: null,
        sidebarToggle: null,
        navItems: null,
        views: {},
        pageTitle: null,
        pageSubtitle: null,
        wsStatus: null,
        systemStatus: null,
        statCards: {},
        // Log Analyzer
        logFileInput: null,
        logContent: null,
        analyzeBtn: null,
        logResultsTable: null,
        logResultsSummary: null,
        logNoResults: null,
        logMinSeverity: null,
        logMaxLines: null,
        logSearchInput: null,
        // FIM
        fimTargetDir: null,
        fimBaselineDir: null,
        fimBaselineName: null,
        fimCreateBaselineBtn: null,
        fimStartWatchBtn: null,
        fimStopWatchBtn: null,
        fimEventsTable: null,
        fimEventCount: null,
        fimTypeFilter: null,
        fimSeverityFilter: null,
        // Rules
        rulesTable: null,
        ruleModal: null,
        ruleForm: null,
        // Reports
        exportFormat: null,
        exportBtn: null,
        reportOutputDir: null,
        // Modals & Toasts
        folderDialogBtn: null,
        fileDialogBtn: null,
        toastContainer: null
    };

    // ============================================================
    // INITIALIZATION
    // ============================================================

    document.addEventListener('DOMContentLoaded', () => {
        cacheDOM();
        bindEvents();
        initPolling();
        showView('dashboard');
        console.log('[AEGIS] Application initialized');
    });

    function cacheDOM() {
        dom.sidebar = document.getElementById('sidebar');
        dom.sidebarToggle = document.getElementById('sidebar-toggle');
        dom.navItems = document.querySelectorAll('[data-view]');
        dom.pageTitle = document.getElementById('pageTitle') || document.getElementById('page-title');
        dom.pageSubtitle = document.getElementById('pageSubtitle') || document.getElementById('page-subtitle');
        dom.wsStatus = document.getElementById('wsStatus') || document.getElementById('ws-status');
        dom.systemStatus = document.getElementById('system-status')
            || document.getElementById('connection-status')
            || document.querySelector('.status-badge');

        // Views
        document.querySelectorAll('[data-view-id]').forEach(v => {
            dom.views[v.dataset.viewId] = v;
        });

        // Dashboard stats
        dom.statCards = {
            logsScanned: document.getElementById('stat-logs-scanned'),
            threatsFound: document.getElementById('stat-threats-found'),
            fimEvents: document.getElementById('stat-fim-events'),
            uptime: document.getElementById('stat-uptime')
        };

        // Log Analyzer
        dom.logFileInput = document.getElementById('log-file-input');
        dom.logContent = document.getElementById('logContent') || document.getElementById('log-content');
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
        dom.fimTypeFilter = document.getElementById('fim-filter-type');
        dom.fimSeverityFilter = document.getElementById('fim-filter-severity');

        // Rules
        dom.rulesTable = document.getElementById('rules-table');
        dom.ruleModal = document.getElementById('rule-modal');
        dom.ruleForm = document.getElementById('rule-form');

        // Reports
        dom.exportFormat = document.getElementById('report-format');
        dom.exportBtn = document.getElementById('btn-generate-report');
        dom.reportOutputDir = document.getElementById('report-output-dir');

        // Dialogs & Toasts
        dom.folderDialogBtn = document.getElementById('folderDialogBtn');
        dom.fileDialogBtn = document.getElementById('fileDialogBtn');
        dom.toastContainer = document.getElementById('toast-container');
    }

    function bindEvents() {
        // Sidebar toggle
        dom.sidebarToggle?.addEventListener('click', toggleSidebar);

        // Theme toggle
        const themeBtn = document.getElementById('theme-toggle') || document.querySelector('[data-theme-toggle]');
        themeBtn?.addEventListener('click', () => {
            const current = document.documentElement.getAttribute('data-theme') || 'dark';
            document.documentElement.setAttribute('data-theme', current === 'dark' ? 'light' : 'dark');
        });

        // Navigation
        dom.navItems.forEach(item => {
            item.addEventListener('click', (e) => {
                e.preventDefault();
                const view = item.dataset.view;
                if (view) showView(view);
            });
        });

        // View All shortcuts on Dashboard
        document.getElementById('view-all-logs')?.addEventListener('click', () => showView('logs'));
        document.getElementById('view-all-fim')?.addEventListener('click', () => showView('fim'));

        // Log Analyzer
        document.getElementById('btn-browse-log')?.addEventListener('click', () => openDialog('file', dom.logFileInput));
        dom.logFileInput?.addEventListener('click', (e) => {
            if (dom.logFileInput.type !== 'file') {
                e.preventDefault();
                openDialog('file', dom.logFileInput);
            }
        });
        document.getElementById('btn-analyze-logs')?.addEventListener('click', analyzeLog);
        document.getElementById('btn-clear-logs')?.addEventListener('click', clearLogResults);
        document.getElementById('log-min-severity')?.addEventListener('change', applyLogFilters);
        document.getElementById('log-max-lines')?.addEventListener('change', applyLogFilters);
        document.getElementById('log-search')?.addEventListener('input', applyLogFilters);
        document.getElementById('btn-load-demo-logs')?.addEventListener('click', loadDemoLogs);

        // FIM
        document.getElementById('btn-browse-target')?.addEventListener('click', () => openDialog('folder', dom.fimTargetDir, true));
        document.getElementById('btn-browse-baseline')?.addEventListener('click', () => openDialog('file', dom.fimBaselineDir, false));

        dom.fimTargetDir?.addEventListener('input', function() {
            const targetDir = this.value.trim();
            if (targetDir && dom.fimBaselineDir) {
                dom.fimBaselineDir.value = getDefaultBaselinePath(targetDir);
            }
        });

        document.getElementById('btn-create-baseline')?.addEventListener('click', createBaseline);
        document.getElementById('btn-scan-fim')?.addEventListener('click', scanFIM);
        document.getElementById('btn-start-watcher')?.addEventListener('click', startWatch);
        document.getElementById('btn-stop-watcher')?.addEventListener('click', stopWatch);
        dom.fimTypeFilter?.addEventListener('change', renderFIMEvents);
        dom.fimSeverityFilter?.addEventListener('change', renderFIMEvents);

        // Rules
        document.getElementById('btn-add-rule')?.addEventListener('click', () => openRuleModal());
        document.getElementById('rules-table')?.addEventListener('click', handleRulesAction);
        document.getElementById('rule-form')?.addEventListener('submit', saveRule);
        document.getElementById('modal-close')?.addEventListener('click', closeModals);
        document.getElementById('modal-cancel')?.addEventListener('click', closeModals);

        // Reports
        document.getElementById('btn-browse-report-dir')?.addEventListener('click', () => openDialog('folder', dom.reportOutputDir));
        document.getElementById('btn-generate-report')?.addEventListener('click', exportReport);

        // Generic Dialog buttons
        dom.folderDialogBtn?.addEventListener('click', () => openDialog('folder', dom.fimTargetDir, true));
        dom.fileDialogBtn?.addEventListener('click', () => openDialog('file', dom.logFileInput));

        // Modal close buttons & backdrop
        document.querySelectorAll('[data-modal-close]').forEach(btn => {
            btn.addEventListener('click', closeModals);
        });
        document.querySelectorAll('.modal-overlay').forEach(overlay => {
            overlay.addEventListener('click', (e) => {
                if (e.target === overlay) closeModals();
            });
        });
    }

    // ============================================================
    // HTTP POLLING
    // ============================================================

    function initPolling() {
        updateWSStatus('connected');
        if (state.pollTimer) clearInterval(state.pollTimer);
        state.pollTimer = setInterval(async () => {
            if (state.currentView === 'dashboard') {
                await loadDashboard();
            } else if (state.currentView === 'fim' && state.watcherRunning) {
                await pollFIMEvents();
            }
        }, 3000);
    }

    function updateWSStatus(status) {
        const dot = dom.wsStatus?.querySelector('.ws-dot');
        const text = dom.wsStatus?.querySelector('.ws-text');
        if (dot) dot.className = 'ws-dot ' + status;
        if (text) text.textContent = status === 'connected' ? 'Server Connected' : 'Disconnected';
    }

    // ============================================================
    // VIEW MANAGEMENT
    // ============================================================

    function showView(viewId) {
        dom.navItems.forEach(item => {
            item.classList.toggle('active', item.dataset.view === viewId);
        });

        Object.values(dom.views).forEach(v => {
            v.classList.remove('active');
        });

        const targetView = dom.views[viewId];
        if (targetView) {
            targetView.classList.add('active');
        }

        state.currentView = viewId;

        const titles = {
            dashboard: { title: 'Command Dashboard', subtitle: 'Real-time security posture overview' },
            logs: { title: 'Log Analyzer', subtitle: 'Analyze logs for threats and anomalies' },
            fim: { title: 'File Integrity Monitor', subtitle: 'Monitor file system changes in real-time' },
            rules: { title: 'Regex Rules Engine', subtitle: 'Manage threat detection patterns' },
            reports: { title: 'Reports & Export', subtitle: 'Generate and export security reports' }
        };
        const t = titles[viewId] || titles.dashboard;
        if (dom.pageTitle) dom.pageTitle.textContent = t.title;
        if (dom.pageSubtitle) dom.pageSubtitle.textContent = t.subtitle;

        switch (viewId) {
            case 'dashboard': loadDashboard(); break;
            case 'logs': break;
            case 'fim': loadFIM(); break;
            case 'rules': loadRules(); break;
            case 'reports': loadReports(); break;
        }
    }

    function toggleSidebar() {
        state.sidebarOpen = !state.sidebarOpen;
        dom.sidebar?.classList.toggle('collapsed', !state.sidebarOpen);
        dom.sidebarToggle?.setAttribute('aria-expanded', state.sidebarOpen);
    }

    // ============================================================
    // API HELPERS & NATIVE DIALOGS
    // ============================================================

    async function api(path, options = {}) {
        const defaults = {
            headers: { 'Content-Type': 'application/json' },
            credentials: 'same-origin'
        };
        const res = await fetch(path, { ...defaults, ...options });
        const ct = res.headers.get('content-type') || '';
        if (!res.ok) {
            if (ct.includes('application/json')) {
                const err = await res.json().catch(() => ({ message: res.statusText }));
                throw new Error(err.message || err.error || `HTTP ${res.status}`);
            }
            throw new Error(`HTTP ${res.status}`);
        }
        if (!ct.includes('application/json')) {
            throw new Error('Unexpected non-JSON response from server');
        }
        return res.json();
    }

    async function postFirstJson(endpoints, payload = null) {
        const options = {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            credentials: 'same-origin'
        };
        if (payload !== null) {
            options.body = JSON.stringify(payload);
        }

        let lastErr = 'Endpoint not found on server';
        for (const ep of endpoints) {
            try {
                const res = await fetch(ep, options);
                const ct = res.headers.get('content-type') || '';
                if (!ct.includes('application/json')) {
                    continue;
                }
                const data = await res.json();
                if (!res.ok) {
                    lastErr = data.message || data.error || `HTTP ${res.status}`;
                    continue;
                }
                return data;
            } catch (e) {
                lastErr = e.message;
            }
        }
        throw new Error(lastErr);
    }

    // Save baseline OUTSIDE the watched target folder so it never triggers false CREATED alerts
    function getDefaultBaselinePath(targetDir) {
        const clean = targetDir.replace(/[\\/]+$/, '');
        const lastSlash = Math.max(clean.lastIndexOf('\\'), clean.lastIndexOf('/'));
        if (lastSlash > 2) {
            const parentDir = clean.substring(0, lastSlash);
            const folderName = clean.substring(lastSlash + 1) || 'fim';
            return `${parentDir}\\${folderName}_baseline.json`;
        }
        return 'baselines\\baseline.json';
    }

    async function openDialog(type, targetInput, isTargetDir = false) {
        const endpoint = type === 'folder' ? '/api/dialog/folder' : '/api/dialog/file';
        try {
            const data = await api(endpoint);
            const selectedPath = data.path || data.filePath || data.directory || '';
            if (selectedPath && targetInput) {
                targetInput.value = selectedPath;
                if (isTargetDir && dom.fimBaselineDir) {
                    dom.fimBaselineDir.value = getDefaultBaselinePath(selectedPath);
                }
            }
        } catch (e) {
            showToast('Dialog error: ' + e.message, 'error');
        }
    }

    // ============================================================
    // DASHBOARD
    // ============================================================

    async function loadDashboard() {
        const statusEl = dom.systemStatus
            || document.getElementById('system-status')
            || document.getElementById('connection-status')
            || document.querySelector('.status-badge');

        try {
            const data = await api('/api/dashboard/stats');
            updateStatCard('logsScanned', data.logsScanned ?? data.totalLogsScanned ?? 0);
            updateStatCard('threatsFound', data.threatsFound ?? data.totalThreats ?? 0);
            updateStatCard('fimEvents', data.fimEventsQueued ?? data.fimEvents ?? data.totalFimEvents ?? 0);
            updateStatCard('uptime', formatUptime(data.uptimeMs ?? data.uptime ?? 0));

            renderCategoryChart(data.threatsByCategory || []);
            renderTimelineChart(data.threatsByHour || []);
            renderRecentScans(data.recentScans || data.recentThreats || []);
            renderDashboardFIMEvents(data.recentFimEvents || state.fimEvents);

            updateWSStatus('connected');
            if (statusEl) {
                const isConnected = data.connected !== false;
                statusEl.textContent = isConnected ? 'Connected' : 'Disconnected';
                statusEl.className = isConnected ? 'status-badge connected' : 'status-badge disconnected';
            }
        } catch (e) {
            console.error('[Dashboard] Load error:', e);
            if (statusEl) {
                statusEl.textContent = 'Disconnected';
                statusEl.className = 'status-badge disconnected';
            }
        }
    }

    function updateStatCard(id, value) {
        const el = dom.statCards[id];
        if (el) {
            el.textContent = typeof value === 'number' ? value.toLocaleString() : value;
        }
    }

    function formatUptime(ms) {
        const s = Math.floor(ms / 1000);
        const h = Math.floor(s / 3600);
        const m = Math.floor((s % 3600) / 60);
        return `${h}h ${m}m`;
    }

    function drawChartGridAndYAxis(ctx, padLeft, padTop, plotW, plotH, maxVal) {
        const rawTicks = [0, Math.round(maxVal / 2), maxVal];
        const ticks = [...new Set(rawTicks)];

        ctx.save();
        ctx.font = '10px system-ui';
        ctx.textAlign = 'right';
        ctx.textBaseline = 'middle';

        ticks.forEach(val => {
            const ratio = maxVal > 0 ? val / maxVal : 0;
            const y = padTop + plotH - ratio * plotH;

            ctx.strokeStyle = val === 0 ? 'rgba(148, 163, 184, 0.25)' : 'rgba(148, 163, 184, 0.08)';
            ctx.lineWidth = 1;
            ctx.beginPath();
            ctx.moveTo(padLeft, y);
            ctx.lineTo(padLeft + plotW, y);
            ctx.stroke();

            ctx.fillStyle = '#94a3b8';
            ctx.fillText(String(val), padLeft - 8, y);
        });
        ctx.restore();
    }

    function formatTimelineHour(item, idx, len) {
        const raw = item.hour ?? item.time ?? item.label ?? item.timestamp ?? '';
        if (typeof raw === 'number') {
            return String(raw).padStart(2, '0') + ':00';
        }
        const str = String(raw).trim();
        const hmMatch = str.match(/(\d{1,2}:\d{2})/);
        if (hmMatch) return hmMatch[1].padStart(5, '0');
        if (/^\d{1,2}$/.test(str)) return str.padStart(2, '0') + ':00';
        if (str) return str.length > 6 ? str.slice(-5) : str;
        return String(idx % 24).padStart(2, '0') + ':00';
    }

    function renderCategoryChart(data) {
        const canvas = document.getElementById('chart-categories');
        if (!canvas) return;
        const ctx = canvas.getContext('2d');
        const total = data.reduce((sum, item) => sum + (item.count || 0), 0);

        ctx.clearRect(0, 0, canvas.width, canvas.height);

        if (total === 0 || data.length === 0) {
            ctx.fillStyle = '#6b7280';
            ctx.font = 'bold 14px system-ui';
            ctx.textAlign = 'center';
            ctx.textBaseline = 'middle';
            ctx.fillText('No threat data', canvas.width / 2, canvas.height / 2 - 8);
            ctx.fillText('Load a log to analyze', canvas.width / 2, canvas.height / 2 + 12);
            return;
        }

        const padLeft = 36;
        const padRight = 16;
        const padTop = 22;
        const padBottom = 30;
        const plotW = canvas.width - padLeft - padRight;
        const plotH = canvas.height - padTop - padBottom;

        const maxCount = Math.max(...data.map(item => item.count || 1), 1);
        drawChartGridAndYAxis(ctx, padLeft, padTop, plotW, plotH, maxCount);

        const barSlot = plotW / data.length;
        const barW = Math.min(48, barSlot * 0.52);

        data.forEach((item, i) => {
            const count = item.count || 0;
            const cx = padLeft + i * barSlot + barSlot / 2;
            const h = (count / maxCount) * plotH;
            const y = padTop + plotH - h;

            const sev = (item.severity || '').toLowerCase();
            ctx.fillStyle = sev === 'critical' ? '#dc2626' :
                sev === 'high' ? '#f59e0b' :
                    sev === 'medium' ? '#10b981' : '#06b6d4';
            ctx.fillRect(cx - barW / 2, y, barW, h);

            // Value above bar
            if (count > 0) {
                ctx.fillStyle = '#e2e8f0';
                ctx.font = 'bold 10px system-ui';
                ctx.textAlign = 'center';
                ctx.textBaseline = 'bottom';
                ctx.fillText(String(count), cx, Math.max(padTop - 4, y - 4));
            }

            // Category label below axis with auto-truncation to prevent overlap
            let label = item.name || item.category || 'Threat';
            ctx.font = '10px system-ui';
            const maxLabelW = barSlot - 6;
            while (label.length > 3 && ctx.measureText(label).width > maxLabelW) {
                label = label.slice(0, -2) + '…';
            }
            ctx.fillStyle = '#cbd5e1';
            ctx.textAlign = 'center';
            ctx.textBaseline = 'top';
            ctx.fillText(label, cx, padTop + plotH + 8);
        });
    }

    function renderTimelineChart(data) {
        const canvas = document.getElementById('chart-timeline');
        if (!canvas) return;
        const ctx = canvas.getContext('2d');
        const total = data.reduce((sum, item) => sum + (item.count || 0), 0);

        ctx.clearRect(0, 0, canvas.width, canvas.height);

        if (total === 0 || data.length === 0) {
            ctx.fillStyle = '#6b7280';
            ctx.font = 'bold 14px system-ui';
            ctx.textAlign = 'center';
            ctx.textBaseline = 'middle';
            ctx.fillText('No threat data', canvas.width / 2, canvas.height / 2 - 8);
            ctx.fillText('Load a log to analyze', canvas.width / 2, canvas.height / 2 + 12);
            return;
        }

        const padLeft = 36;
        const padRight = 20;
        const padTop = 22;
        const padBottom = 30;
        const plotW = canvas.width - padLeft - padRight;
        const plotH = canvas.height - padTop - padBottom;

        const maxVal = Math.max(...data.map(item => item.count || 0), 1);
        drawChartGridAndYAxis(ctx, padLeft, padTop, plotW, plotH, maxVal);

        const points = data.map((item, i) => {
            const count = item.count || 0;
            const x = padLeft + (i / Math.max(1, data.length - 1)) * plotW;
            const y = padTop + plotH - (count / maxVal) * plotH;
            return { x, y, count };
        });

        // Area fill
        ctx.fillStyle = 'rgba(6, 182, 212, 0.15)';
        ctx.beginPath();
        ctx.moveTo(points[0].x, padTop + plotH);
        points.forEach(pt => ctx.lineTo(pt.x, pt.y));
        ctx.lineTo(points[points.length - 1].x, padTop + plotH);
        ctx.closePath();
        ctx.fill();

        // Line stroke
        ctx.strokeStyle = '#06b6d4';
        ctx.lineWidth = 2;
        ctx.beginPath();
        ctx.moveTo(points[0].x, points[0].y);
        for (let i = 1; i < points.length; i++) {
            ctx.lineTo(points[i].x, points[i].y);
        }
        ctx.stroke();

        // X-axis hour labels spaced cleanly (minimum 54px apart)
        const minLabelGap = 54;
        const maxTicks = Math.max(2, Math.floor(plotW / minLabelGap));
        const step = Math.max(1, Math.ceil((data.length - 1) / maxTicks));

        ctx.font = '10px system-ui';
        ctx.textAlign = 'center';
        ctx.textBaseline = 'top';

        for (let i = 0; i < data.length; i += step) {
            const pt = points[i];
            ctx.strokeStyle = 'rgba(148, 163, 184, 0.35)';
            ctx.lineWidth = 1;
            ctx.beginPath();
            ctx.moveTo(pt.x, padTop + plotH);
            ctx.lineTo(pt.x, padTop + plotH + 4);
            ctx.stroke();

            ctx.fillStyle = '#94a3b8';
            ctx.fillText(formatTimelineHour(data[i], i, data.length), pt.x, padTop + plotH + 7);
        }

        // Peak marker & count
        const peak = points.reduce((best, pt) => (pt.count > best.count ? pt : best), points[0]);
        if (peak && peak.count > 0) {
            ctx.fillStyle = '#06b6d4';
            ctx.beginPath();
            ctx.arc(peak.x, peak.y, 3.5, 0, Math.PI * 2);
            ctx.fill();

            ctx.fillStyle = '#f8fafc';
            ctx.font = 'bold 10px system-ui';
            ctx.textAlign = 'center';
            ctx.textBaseline = 'bottom';
            ctx.fillText(String(peak.count), peak.x, Math.max(padTop - 4, peak.y - 6));
        }
    }
    function renderRecentScans(scans) {
        const container = document.getElementById('recentScans') || document.getElementById('recent-suspicious-body') || document.querySelector('#recent-threats-table tbody');
        if (!container) return;
        if (!scans || !scans.length) {
            if (container.tagName === 'TBODY') {
                container.innerHTML = '<tr><td colspan="4" class="empty-cell">No suspicious activity yet</td></tr>';
            } else {
                container.innerHTML = '<div class="empty-state">No recent scans</div>';
            }
            return;
        }
        if (container.tagName === 'TBODY') {
            container.innerHTML = scans.slice(0, 5).map(s => `
                <tr>
                    <td>${escapeHtml(formatTime(s.timestamp || s.time))}</td>
                    <td><span class="badge ${(s.severity || 'medium').toLowerCase()}">${escapeHtml(s.severity || 'MEDIUM')}</span></td>
                    <td>${escapeHtml(s.rule || s.ruleName || s.name || 'Rule')}</td>
                    <td>${escapeHtml(s.message || `${s.threats || 0} threats detected`)}</td>
                </tr>
            `).join('');
        } else {
            container.innerHTML = scans.map(s => `
                <div class="scan-item">
                    <span class="scan-name">${escapeHtml(s.name || s.rule || 'Scan')}</span>
                    <span class="scan-time">${escapeHtml(formatTime(s.time || s.timestamp))}</span>
                    <span class="scan-threats">${s.threats || 0} threats</span>
                </div>
            `).join('');
        }
    }

    function renderDashboardFIMEvents(events) {
        const tbody = document.getElementById('dashboard-fim-body') || document.querySelector('#fim-events-table tbody');
        if (!tbody) return;
        if (!events || !events.length) {
            tbody.innerHTML = '<tr><td colspan="4" class="empty-cell">No FIM events yet</td></tr>';
            return;
        }
        tbody.innerHTML = events.slice(0, 5).map(e => `
            <tr>
                <td>${escapeHtml(formatTime(e.timestamp))}</td>
                <td>${escapeHtml(e.type || e.changeType || 'MODIFIED')}</td>
                <td>${escapeHtml(extractFimFileName(e))}</td>
                <td><span class="badge ${(e.severity || 'medium').toLowerCase()}">${escapeHtml(e.severity || 'MEDIUM')}</span></td>
            </tr>
        `).join('');
    }

    // ============================================================
    // LOG ANALYZER
    // ============================================================

    async function analyzeLog() {
        const content = dom.logContent ? dom.logContent.value.trim() : '';
        const filePath = dom.logFileInput ? dom.logFileInput.value.trim() : '';

        if (!content && !filePath) {
            showToast('Please select a log file or enter log content', 'warning');
            return;
        }

        if (dom.analyzeBtn) {
            dom.analyzeBtn.disabled = true;
            dom.analyzeBtn.textContent = 'Analyzing...';
        }

        try {
            const data = await api('/api/logs/analyze', {
                method: 'POST',
                body: JSON.stringify({
                    content,
                    filePath,
                    minSeverity: dom.logMinSeverity?.value || 'MEDIUM',
                    maxLines: parseInt(dom.logMaxLines?.value || '10000', 10)
                })
            });
            const entries = data.threats || data.suspiciousEntries || data.entries || [];
            state.scanReport = { ...data, threats: entries };
            applyLogFilters();
            await loadDashboard();
            showToast(`Analysis complete: ${entries.length} threats found`, 'success');
        } catch (e) {
            showToast('Analysis failed: ' + e.message, 'error');
        } finally {
            if (dom.analyzeBtn) {
                dom.analyzeBtn.disabled = false;
                dom.analyzeBtn.textContent = 'Analyze';
            }
        }
    }

    function clearLogResults() {
        if (dom.logContent) dom.logContent.value = '';
        if (dom.logFileInput) dom.logFileInput.value = '';
        state.scanReport = null;
        if (dom.logResultsTable) dom.logResultsTable.style.display = 'none';
        if (dom.logResultsSummary) dom.logResultsSummary.style.display = 'none';
        if (dom.logNoResults) dom.logNoResults.style.display = '';
        showToast('Log results cleared', 'info');
    }

    async function loadDemoLogs() {
        try {
            const data = await api('/api/logs/demo', { method: 'POST' });
            const entries = data.threats || data.suspiciousEntries || data.entries || [];
            state.scanReport = { ...data, threats: entries };
            applyLogFilters();
            await loadDashboard();
            showToast(`Demo logs loaded (${entries.length} threats)`, 'success');
        } catch (e) {
            showToast('Failed to load demo logs: ' + e.message, 'error');
        }
    }

    function applyLogFilters() {
        const severity = dom.logMinSeverity?.value || 'MEDIUM';
        const maxLines = parseInt(dom.logMaxLines?.value || '10000', 10);
        const search = (dom.logSearchInput?.value || '').toLowerCase();
        renderAnalysisResults(state.scanReport, severity, maxLines, search);
    }

    function renderAnalysisResults(report, severity = 'MEDIUM', maxLines = 10000, search = '') {
        const table = dom.logResultsTable;
        const summary = dom.logResultsSummary;
        const noResults = dom.logNoResults;
        if (!table) return;

        const threats = report?.threats || [];
        const severityOrder = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };
        const minRank = severityOrder[severity.toUpperCase()] ?? 2;

        let filteredThreats = threats.filter(t => {
            const tSeverity = (t.severity || 'MEDIUM').toUpperCase();
            return (severityOrder[tSeverity] ?? 3) <= minRank;
        });

        if (search) {
            filteredThreats = filteredThreats.filter(t =>
                (t.message || '').toLowerCase().includes(search) ||
                (t.rule || t.ruleName || '').toLowerCase().includes(search)
            );
        }

        const displayedThreats = filteredThreats.slice(0, maxLines);

        if (displayedThreats.length === 0) {
            table.style.display = 'none';
            if (summary) summary.style.display = 'none';
            if (noResults) noResults.style.display = '';
            return;
        }

        table.style.display = '';
        if (noResults) noResults.style.display = 'none';
        if (summary) {
            summary.style.display = '';
            summary.innerHTML = `
                <span class="badge">${displayedThreats.length}</span> entries,
                <span class="badge critical">${displayedThreats.filter(t => (t.severity || '').toUpperCase() === 'CRITICAL').length}</span> critical,
                <span class="badge high">${displayedThreats.filter(t => (t.severity || '').toUpperCase() === 'HIGH').length}</span> high,
                <span class="badge medium">${displayedThreats.filter(t => (t.severity || '').toUpperCase() === 'MEDIUM').length}</span> medium
            `;
        }

        const tbody = table.querySelector('tbody');
        if (!tbody) return;

        tbody.innerHTML = displayedThreats.map((t, i) => `
            <tr>
                <td>${i + 1}</td>
                <td>${escapeHtml(t.timestamp || '')}</td>
                <td><span class="badge info">${escapeHtml(t.level || 'INFO')}</span></td>
                <td><span class="badge ${(t.severity || 'LOW').toLowerCase()}">${escapeHtml(t.severity || 'LOW')}</span></td>
                <td>${escapeHtml(t.rule || t.ruleName || 'N/A')}</td>
                <td>${escapeHtml(t.message ? t.message.substring(0, 120) + (t.message.length > 120 ? '...' : '') : '')}</td>
            </tr>
        `).join('');
    }

    // ============================================================
    // FILE INTEGRITY MONITOR (FIM)
    // ============================================================

    async function loadFIM() {
        try {
            const data = await api('/api/fim/baseline');
            const defaultDir = data.baselineDir || 'C:\\Users\\pc\\Downloads';
            if (dom.fimTargetDir && !dom.fimTargetDir.value) {
                dom.fimTargetDir.value = defaultDir;
            }
            if (dom.fimBaselineDir && !dom.fimBaselineDir.value) {
                dom.fimBaselineDir.value = getDefaultBaselinePath(dom.fimTargetDir?.value || defaultDir);
            }
            await pollFIMEvents();
            renderFIMEvents();
        } catch (e) {
            console.error('[FIM] Load error:', e);
        }
    }

    async function createBaseline() {
        const targetDir = dom.fimTargetDir?.value.trim();
        if (!targetDir) {
            showToast('Please select a target directory', 'warning');
            return;
        }

        let baselineFile = dom.fimBaselineDir?.value.trim() || getDefaultBaselinePath(targetDir);
        const normTarget = targetDir.replace(/[\\/]+$/, '').toLowerCase() + '\\';
        if (baselineFile.toLowerCase().startsWith(normTarget)) {
            baselineFile = getDefaultBaselinePath(targetDir);
            if (dom.fimBaselineDir) dom.fimBaselineDir.value = baselineFile;
        }

        if (dom.fimCreateBaselineBtn) {
            dom.fimCreateBaselineBtn.disabled = true;
            dom.fimCreateBaselineBtn.textContent = 'Creating...';
        }

        try {
            const recursive = document.getElementById('fim-recursive')?.checked ?? true;
            const followSymlinks = document.getElementById('fim-symlinks')?.checked ?? false;
            const data = await api('/api/fim/baseline', {
                method: 'POST',
                body: JSON.stringify({ targetDir, baselineFile, baselineName: baselineFile, recursive, followSymlinks })
            });
            showToast(`Baseline created: ${data.fileCount || 0} files`, 'success');
        } catch (e) {
            showToast('Failed to create baseline: ' + e.message, 'error');
        } finally {
            if (dom.fimCreateBaselineBtn) {
                dom.fimCreateBaselineBtn.disabled = false;
                dom.fimCreateBaselineBtn.textContent = 'Create Baseline';
            }
        }
    }

    async function scanFIM() {
        const targetDir = dom.fimTargetDir?.value.trim();
        const baselineFile = dom.fimBaselineDir?.value.trim();

        if (!targetDir || !baselineFile) {
            showToast('Please select both target directory and baseline file', 'warning');
            return;
        }

        try {
            const data = await api('/api/fim/scan', {
                method: 'POST',
                body: JSON.stringify({ targetDir, baselineFile })
            });
            const changes = data.changes || data.events || [];
            if (changes.length > 0) { const seen = new Set(state.fimEvents.map(e => (e.type||e.changeType)+'|'+(e.relativePath||e.filePath||e.file)+'|'+(e.timestamp||''))); const fresh = changes.filter(x => !seen.has((x.type||x.changeType)+'|'+(x.relativePath||x.filePath||x.file)+'|'+(x.timestamp||''))); state.fimEvents = [...fresh, ...state.fimEvents].slice(0, 500); }
            renderFIMEvents();
            await pollFIMEvents();
            await loadDashboard();
            const s = data.summary || {};
            showToast(`Scan completed: ${s.added || 0} added, ${s.modified || 0} modified, ${s.deleted || 0} deleted`, 'success');
        } catch (e) {
            showToast('Scan failed: ' + e.message, 'error');
        }
    }

    async function startWatch() {
        const targetDir = dom.fimTargetDir?.value.trim();
        if (!targetDir) {
            showToast('Please select a target directory', 'warning');
            return;
        }

        try {
            await postFirstJson([
                '/api/fim/monitor/start',
                '/api/fim/watch',
                '/api/fim/start'
            ], {
                targetDir,
                directory: targetDir,
                path: targetDir,
                baselineFile: dom.fimBaselineDir?.value.trim() || ''
            });

            state.watcherRunning = true;
            if (dom.fimStartWatchBtn) dom.fimStartWatchBtn.disabled = true;
            if (dom.fimStopWatchBtn) dom.fimStopWatchBtn.disabled = false;
            updateWatcherUI(true, 1);
            showToast('Real-time monitoring started', 'success');
        } catch (e) {
            showToast('Failed to start monitoring: ' + e.message, 'error');
        }
    }

    async function stopWatch() {
        try {
            await postFirstJson([
                '/api/fim/monitor/stop',
                '/api/fim/unwatch',
                '/api/fim/stop'
            ]);
            await pollFIMEvents();
        } catch (_) {}

        state.watcherRunning = false;
        if (dom.fimStartWatchBtn) dom.fimStartWatchBtn.disabled = false;
        if (dom.fimStopWatchBtn) dom.fimStopWatchBtn.disabled = true;
        updateWatcherUI(false, 0);
        showToast('Monitoring stopped', 'info');
    }

    function updateWatcherUI(running, count) {
        const statusEl = document.getElementById('fim-status') || document.getElementById('watcher-status');
        if (statusEl) statusEl.textContent = running ? 'Running' : 'Stopped';

        const countEl = document.getElementById('fim-watched-dirs')
            || document.getElementById('fim-watched-count')
            || document.getElementById('fim-watched')
            || document.getElementById('watched-dirs');

        if (countEl) {
            countEl.textContent = String(count);
            return;
        }

        document.querySelectorAll('span, div, p, td, label, strong').forEach(el => {
            if (el.children.length === 0 && el.textContent.trim().startsWith('Watched Directories')) {
                const parent = el.parentElement;
                if (parent) {
                    parent.querySelectorAll('*').forEach(child => {
                        if (child !== el && child.children.length === 0 && /^\d+$/.test(child.textContent.trim())) {
                            child.textContent = String(count);
                        }
                    });
                }
            }
        });
    }

    async function pollFIMEvents() {
        try {
            const data = await api('/api/fim/events');
            const isRunning = Boolean(data.monitoring);
            state.watcherRunning = isRunning;
            if (dom.fimStartWatchBtn) dom.fimStartWatchBtn.disabled = isRunning;
            if (dom.fimStopWatchBtn) dom.fimStopWatchBtn.disabled = !isRunning;
            updateWatcherUI(isRunning, isRunning ? 1 : 0);

            const incoming = data.events || data.changes || [];
            if (Array.isArray(incoming) && incoming.length > 0) {
                state.fimEvents = [...incoming, ...state.fimEvents].slice(0, 500);
                renderFIMEvents();
            }
        } catch (_) {}
    }

    function extractFimFileName(e) {
        const candidates = [e.relativePath, e.file, e.filePath, e.path, e.fileName, e.name];
        for (const c of candidates) {
            if (typeof c === 'string' && c.trim()) {
                return c.trim();
            }
        }
        if (typeof e.details === 'string' && e.details.includes(':')) {
            return e.details.split(':').slice(1).join(':').trim();
        }
        return '';
    }

    function toggleFimEmptyState(hasRows) {
        const table = dom.fimEventsTable;
        if (!table) return;
        const card = table.closest('.card') || table.parentElement?.parentElement || table.parentElement;
        if (!card) return;
        card.querySelectorAll('.empty-state, #fim-no-changes, #fim-no-events').forEach(el => {
            el.style.display = hasRows ? 'none' : '';
        });
        const wrapper = table.parentElement;
        if (wrapper && wrapper.nextElementSibling && wrapper.nextElementSibling.tagName === 'DIV') {
            wrapper.nextElementSibling.style.display = hasRows ? 'none' : '';
        }
    }

    function renderFIMEvents() {
        const tbody = dom.fimEventsTable?.querySelector('tbody');
        if (!tbody) return;

        const typeFilter = (dom.fimTypeFilter?.value || 'ALL').toUpperCase();
        const sevFilter = (dom.fimSeverityFilter?.value || 'ALL').toUpperCase();

        const filtered = state.fimEvents.filter(e => {
            const t = (e.type || e.changeType || '').toUpperCase();
            const s = (e.severity || 'MEDIUM').toUpperCase();
            if (typeFilter !== 'ALL' && t !== typeFilter) return false;
            if (sevFilter !== 'ALL' && s !== sevFilter) return false;
            return true;
        });

        toggleFimEmptyState(filtered.length > 0);

        if (!filtered.length) {
            tbody.innerHTML = '';
            return;
        }

        tbody.innerHTML = filtered.slice(0, 100).map(e => `
            <tr class="fim-event severity-${(e.severity || 'medium').toLowerCase()}">
                <td>${escapeHtml(formatTime(e.timestamp))}</td>
                <td>${escapeHtml(e.type || e.changeType || 'MODIFIED')}</td>
                <td><span class="badge ${(e.severity || 'medium').toLowerCase()}">${escapeHtml(e.severity || 'MEDIUM')}</span></td>
                <td>${escapeHtml(extractFimFileName(e))}</td>
                <td>${escapeHtml(e.details || e.description || '')}</td>
            </tr>
        `).join('');
    }

    // ============================================================
    // REGEX RULES ENGINE
    // ============================================================

    async function loadRules() {
        try {
            const data = await api('/api/rules');
            state.rules = Array.isArray(data) ? data : (data.rules || []);
            renderRules();
        } catch (e) {
            showToast('Failed to load rules: ' + e.message, 'error');
        }
    }

    function extractRulePattern(pat) {
        if (typeof pat === 'string') return pat;
        if (pat && typeof pat === 'object') {
            return pat.pattern || pat.regex || pat.source || Object.values(pat).find(v => typeof v === 'string') || '';
        }
        return '';
    }

    function renderRules() {
        const tbody = dom.rulesTable?.querySelector('tbody');
        if (!tbody) return;

        if (!state.rules.length) {
            tbody.innerHTML = '<tr><td colspan="7" class="empty-cell">No detection rules configured.</td></tr>';
            return;
        }

        tbody.innerHTML = state.rules.map(r => {
            const patStr = extractRulePattern(r.pattern);
            return `
            <tr data-rule-id="${escapeHtml(r.id)}">
                <td>
                    <input type="checkbox" data-action="toggle" data-id="${escapeHtml(r.id)}" ${r.enabled !== false ? 'checked' : ''}>
                </td>
                <td><code>${escapeHtml(r.id || '')}</code></td>
                <td>${escapeHtml(r.name || r.id || '')}</td>
                <td>${escapeHtml(r.category || 'General')}</td>
                <td><span class="badge ${(r.severity || 'medium').toLowerCase()}">${escapeHtml(r.severity || 'MEDIUM')}</span></td>
                <td><code>${escapeHtml(patStr)}</code></td>
                <td>
                    <button type="button" class="btn btn-sm" data-action="edit" data-id="${escapeHtml(r.id)}">Edit</button>
                    <button type="button" class="btn btn-sm btn-danger" data-action="delete" data-id="${escapeHtml(r.id)}">Delete</button>
                </td>
            </tr>
        `;
        }).join('');
    }
    async function handleRulesAction(e) {
        const target = e.target.closest('[data-action]');
        if (!target) return;
        const action = target.dataset.action;
        const id = target.dataset.id;

        if (action === 'toggle') {
            try {
                await api('/api/rules/toggle', {
                    method: 'POST',
                    body: JSON.stringify({ id, enabled: target.checked })
                });
                showToast('Rule status updated', 'success');
            } catch (err) {
                target.checked = !target.checked;
                showToast('Failed to toggle rule: ' + err.message, 'error');
            }
        } else if (action === 'edit') {
            const rule = state.rules.find(r => String(r.id) === String(id));
            if (rule) openRuleModal(rule);
        } else if (action === 'delete') {
            try {
                await api(`/api/rules/${encodeURIComponent(id)}`, { method: 'DELETE' });
                await loadRules();
                showToast('Rule deleted', 'info');
            } catch (err) {
                showToast('Failed to delete rule: ' + err.message, 'error');
            }
        }
    }

    function openRuleModal(rule = null) {
        state.editingRuleId = rule ? rule.id : null;
        if (!dom.ruleModal) return;
        if (dom.ruleForm) {
            dom.ruleForm.reset();
            if (rule) {
                const nameInput = dom.ruleForm.querySelector('[name="name"]');
                const patternInput = dom.ruleForm.querySelector('[name="pattern"]');
                const severityInput = dom.ruleForm.querySelector('[name="severity"]');
                const categoryInput = dom.ruleForm.querySelector('[name="category"]');
                if (nameInput) nameInput.value = rule.name || '';
                if (patternInput) patternInput.value = rule.pattern || '';
                if (severityInput) severityInput.value = rule.severity || 'MEDIUM';
                if (categoryInput) categoryInput.value = rule.category || 'General';
            }
        }
        dom.ruleModal.classList.add('active');
        dom.ruleModal.style.display = 'flex';
    }

    async function saveRule(e) {
        e.preventDefault();
        if (!dom.ruleForm) return;
        const formData = new FormData(dom.ruleForm);
        const payload = {
            id: state.editingRuleId || ('custom-' + Date.now()),
            name: formData.get('name'),
            pattern: formData.get('pattern'),
            severity: formData.get('severity') || 'MEDIUM',
            category: formData.get('category') || 'General',
            enabled: true
        };

        try {
            await api('/api/rules', {
                method: 'POST',
                body: JSON.stringify(payload)
            });
            closeModals();
            await loadRules();
            showToast('Rule saved successfully', 'success');
        } catch (err) {
            showToast('Failed to save rule: ' + err.message, 'error');
        }
    }

    function closeModals() {
        document.querySelectorAll('.modal-overlay, .modal').forEach(m => {
            m.classList.remove('active');
            m.style.display = 'none';
        });
        state.editingRuleId = null;
    }

    // ============================================================
    // REPORTS & EXPORT
    // ============================================================

    function loadReports() {
        if (dom.reportOutputDir && !dom.reportOutputDir.value) {
            dom.reportOutputDir.value = 'reports';
        }
    }

    async function exportReport() {
        const format = (dom.exportFormat?.value || 'html').toLowerCase();

        if (dom.exportBtn) {
            dom.exportBtn.disabled = true;
            dom.exportBtn.textContent = 'Generating...';
        }

        try {
            const res = await fetch(`/api/export?format=${encodeURIComponent(format)}`, {
                method: 'GET',
                credentials: 'same-origin'
            });
            if (!res.ok) {
                const err = await res.json().catch(() => ({ error: res.statusText }));
                throw new Error(err.error || err.message || `HTTP ${res.status}`);
            }

            const blob = await res.blob();
            const disposition = res.headers.get('Content-Disposition') || '';
            const match = disposition.match(/filename="([^"]+)"/);
            const fileName = match ? match[1] : `aegis-report.${format}`;

            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = fileName;
            document.body.appendChild(a);
            a.click();
            a.remove();
            URL.revokeObjectURL(url);

            showToast(`Report downloaded: ${fileName}`, 'success');
        } catch (e) {
            showToast('Export failed: ' + e.message, 'error');
        } finally {
            if (dom.exportBtn) {
                dom.exportBtn.disabled = false;
                dom.exportBtn.textContent = 'Generate Report';
            }
        }
    }

    // ============================================================
    // UTILITIES
    // ============================================================

    function showToast(message, type = 'info') {
        if (!dom.toastContainer) {
            console.log(`[Toast:${type}] ${message}`);
            return;
        }
        const toast = document.createElement('div');
        toast.className = `toast toast-${type}`;
        toast.textContent = message;
        dom.toastContainer.appendChild(toast);
        setTimeout(() => {
            toast.remove();
        }, 4000);
    }

    function escapeHtml(str) {
        if (str === null || str === undefined) return '';
        return String(str)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    }

    function formatTime(ts) {
        if (!ts) return new Date().toLocaleTimeString();
        if (typeof ts === 'number') return new Date(ts).toLocaleTimeString(); const d = new Date(ts); if (!isNaN(d.getTime()) && String(ts).includes('T')) return d.toLocaleTimeString();
        return String(ts);
    }

})();