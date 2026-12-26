        const API_URL = '/api/full-stats';
        const AI_API_URL = '/api/ai-analysis';
        const REFRESH_INTERVAL = 2000;
        const AI_REFRESH_INTERVAL = 30000;

        const VIEW_META = {
            overview: ['Overview', 'Real-time network telemetry, protocol analytics & cleartext hygiene'],
            activity: ['Live Activity Stream', 'Human-readable feed of services, URLs, and DNS lookups across devices'],
            secrets: ['Secret & Encryption Audit', 'Redacted cleartext credential leak detection and encryption posture'],
            devices: ['Devices & Bandwidth', 'Discovered hosts, MAC vendors, and top talkers'],
            connections: ['Connections & Ports', 'Active IP flows, protocols, and destination port breakdown'],
            packets: ['Packet Inspector', 'Live packet buffer and server-side packet search — click any packet for deep inspection'],
            sites: ['Sites & DNS', 'Observed domains via TLS SNI and DNS queries by client'],
            http: ['Cleartext HTTP', 'Unencrypted HTTP requests observed on the wire'],
            pcap: ['PCAP Lab', 'Upload or snapshot PCAP files for full deep-dive text and AI reports'],
            history: ['Persistent History', 'Searchable SQLite archive across restarts'],
            detections: ['Detections & Alerts', 'Stateful behavioral detections, YAML rules, MITRE ATT&CK mapping and alert lifecycle'],
            ai: ['AI Analyst', 'Provider-agnostic security analyst chat grounded in live capture context'],
            reports: ['Incident Reports', 'Generate Markdown, HTML or JSON incident reports from live state'],
            settings: ['Settings & Rules', 'Runtime configuration, detection rules, notifications and integrations'],
            tokens: ['API Tokens', 'Hashed bearer tokens for API automation and integrations'],
            cases: ['Incident Cases', 'Correlated incident case locker with STIX 2.1 and Markdown export'],
            mitre: ['MITRE ATT&CK Matrix', 'Interactive ATT&CK coverage and live alert heatmap across all tactics'],
            audit: ['Audit & Threat Intel', 'Abuse.ch IOC feeds, active host containment, Flight Recorder PCAP evidence, and SHA-256 audit log'],
            fleet: ['Fleet & Scale', 'Distributed edge sensors, pluggable storage backends, behavioral baselines, and eBPF readiness']
        };

        let csrfToken = '';
        let sessionInfo = { auth_required: false, authenticated: true };
        let packetCache = [];
        let lastPacketId = -1;
        let lastTotal = 0;
        let severityFilter = 'all';
        let paused = false;
        let lastData = null;
        let sseConnected = false;

        async function apiFetch(url, opts = {}) {
            opts = Object.assign({ cache: 'no-store', credentials: 'same-origin' }, opts);
            const method = (opts.method || 'GET').toUpperCase();
            if (method !== 'GET' && method !== 'HEAD' && csrfToken) {
                opts.headers = Object.assign({}, opts.headers || {}, { 'X-CSRF-Token': csrfToken });
            }
            return fetch(url, opts);
        }

        async function loadSession() {
            try {
                const r = await apiFetch('/api/session', { cache: 'no-store' });
                if (!r.ok) return;
                sessionInfo = await r.json();
                csrfToken = sessionInfo.csrf_token || '';
                document.getElementById('logoutBtn').style.display = sessionInfo.auth_required ? 'inline-flex' : 'none';
                const roleBadge = document.getElementById('roleBadge');
                if (roleBadge && sessionInfo.role) {
                    roleBadge.textContent = sessionInfo.role;
                    roleBadge.className = 'badge ' + (sessionInfo.role === 'admin' ? 'badge-amber' : 'badge-sky');
                    roleBadge.style.display = 'inline-flex';
                }
                if (sessionInfo.role === 'viewer') {
                    const pauseBtn = document.getElementById('pauseBtn');
                    if (pauseBtn) pauseBtn.disabled = true;
                }
            } catch (e) { /* ignore */ }
        }

        function canWrite() {
            return !sessionInfo.role || sessionInfo.role === 'admin';
        }

        async function logout() {
            try { await apiFetch('/api/logout', { method: 'POST' }); } catch (e) { /* ignore */ }
            window.location.href = '/login';
        }

        function connectEvents() {
            if (!window.EventSource) return;
            try {
                const es = new EventSource('/api/events');
                es.onopen = () => { sseConnected = true; };
                es.onerror = () => { sseConnected = false; };
                es.addEventListener('alert', e => {
                    try {
                        const a = JSON.parse(e.data);
                        if (document.getElementById('view-detections').classList.contains('active')) loadDetections();
                        const badge = document.getElementById('navDetCount');
                        if (badge && a && a.severity) {
                            const n = parseInt(badge.textContent || '0', 10) + 1;
                            badge.textContent = String(n);
                        }
                    } catch (err) { /* ignore */ }
                });
                es.addEventListener('alert_update', () => {
                    if (document.getElementById('view-detections').classList.contains('active')) loadDetections();
                });
                es.addEventListener('capture', e => {
                    try { setPausedUI(!!JSON.parse(e.data).paused); } catch (err) { /* ignore */ }
                });
            } catch (e) { /* polling fallback stays active */ }
        }

        function setPausedUI(value) {
            paused = !!value;
            const btn = document.getElementById('pauseBtn');
            if (!btn) return;
            btn.textContent = paused ? 'Resume' : 'Pause';
            btn.classList.toggle('primary', paused);
        }

        // Rolling live telemetry history for the SVG throughput chart
        const MAX_POINTS = 40;
        const ppsSeries = [];
        const kbpsSeries = [];
        let prevTotalPackets = null;
        let prevTotalBytes = null;
        let prevSampleTime = null;

        function escapeHtml(v) {
            return String(v).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
                .replace(/"/g, '&quot;').replace(/'/g, '&#39;').replace(/`/g, '&#96;');
        }

        function deepEscape(v) {
            if (typeof v === 'string') return escapeHtml(v);
            if (Array.isArray(v)) return v.map(deepEscape);
            if (v && typeof v === 'object') {
                const o = {};
                for (const k of Object.keys(v)) o[escapeHtml(k)] = deepEscape(v[k]);
                return o;
            }
            return v;
        }

        function showView(name) {
            document.querySelectorAll('.nav-item').forEach(el => el.classList.toggle('active', el.dataset.view === name));
            document.querySelectorAll('.view').forEach(el => el.classList.toggle('active', el.id === 'view-' + name));
            const mainArea = document.getElementById('mainArea');
            if (mainArea) mainArea.classList.toggle('soc-lock', name === 'overview');
            const [t, s] = VIEW_META[name] || ['WirePulse', ''];
            document.getElementById('viewTitle').textContent = t;
            document.getElementById('viewSub').textContent = s;
            if (name === 'overview') setTimeout(() => window.dispatchEvent(new Event('resize')), 60);
            if (name === 'detections') loadDetections();
            if (name === 'ai') loadAIStatus();
            if (name === 'settings') loadSettings();
            if (name === 'tokens') loadTokens();
            if (name === 'cases') loadCases();
            if (name === 'audit') loadAuditIntel();
            if (name === 'fleet') loadFleet();
        }

        async function togglePause() {
            const target = !paused;
            try {
                const r = await apiFetch(target ? '/api/capture/pause' : '/api/capture/resume', { method: 'POST' });
                const j = await r.json();
                if (!r.ok) throw new Error(j.error || `HTTP ${r.status}`);
                setPausedUI(!!j.paused);
                if (!paused) fetchStats();
            } catch (e) {
                const btn = document.getElementById('pauseBtn');
                btn.textContent = 'Error';
                setTimeout(() => setPausedUI(paused), 1200);
            }
        }

        function toggleAI() {
            const c = document.getElementById('aiCorner');
            c.classList.toggle('minimized');
            document.getElementById('aiToggle').textContent = c.classList.contains('minimized') ? '+' : '−';
        }

        function setSeverityFilter(sev, btn) {
            severityFilter = sev;
            document.querySelectorAll('.sev-btn').forEach(b => b.classList.remove('active'));
            if (btn) btn.classList.add('active');
            if (lastData) renderAlerts(lastData.alerts || []);
        }

        function applyFilter() {
            const q = (document.getElementById('globalFilter')?.value || '').trim();
            const chip = document.getElementById('activeFilterChip');
            if (chip) {
                chip.classList.toggle('active', !!q);
                if (q) chip.textContent = `FILTER: ${q.slice(0, 18)} ×`;
            }
            if (lastData) updateDashboard(lastData);
        }

        function setCrossFilter(q) {
            const inp = document.getElementById('globalFilter');
            if (inp) inp.value = q || '';
            applyFilter();
        }

        function clearGlobalFilter() {
            setCrossFilter('');
        }

        async function blockHostPrompt(ip, reason = 'Manual SOC containment') {
            if (!ip) return;
            const mins = prompt(`Quarantine / block ${ip} for how many minutes?`, '60');
            if (mins === null) return;
            try {
                const r = await apiFetch('/api/respond/block', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ ip, reason, duration_minutes: parseInt(mins, 10) || 60 })
                });
                const d = await r.json();
                if (!r.ok) throw new Error(d.error || `HTTP ${r.status}`);
                alert(`Contained ${d.ip} (${d.mode}): ${d.note}`);
                if (document.getElementById('view-settings')?.classList.contains('active')) loadSettings();
            } catch (e) {
                alert('Containment failed: ' + e.message);
            }
        }

        async function refreshThreatIntel() {
            try {
                const r = await apiFetch('/api/threat-intel/refresh', { method: 'POST' });
                const d = await r.json();
                if (!r.ok) throw new Error(d.error || `HTTP ${r.status}`);
                alert(`Threat Intel synced: ${(d.counts || {}).total || 0} IOCs loaded.`);
            } catch (e) {
                alert('Threat Intel refresh failed: ' + e.message);
            }
        }

        // ---- Cmd+K Command Palette ----
        let cmdSelectedIdx = 0;
        let cmdCurrentItems = [];

        function getCmdItems() {
            const items = [
                { label: 'Overview — Zero-Scroll SOC Wallboard', sub: 'View', run: () => showView('overview') },
                { label: 'Packets — 3-Pane Wireshark Workbench', sub: 'View', run: () => showView('packets') },
                { label: 'Detections & Alerts', sub: 'View', run: () => { showView('detections'); loadDetections(); } },
                { label: 'Incident Case Locker (STIX 2.1)', sub: 'View', run: () => { showView('cases'); loadCases(); } },
                { label: 'Audit Log, Threat Intel & Containment', sub: 'View', run: () => { showView('audit'); loadAuditIntel(); } },
                { label: 'Distributed Fleet, Storage & eBPF', sub: 'View', run: () => { showView('fleet'); loadFleet(); } },
                { label: 'Secret & Encryption Hygiene Audit', sub: 'View', run: () => showView('secrets') },
                { label: 'Devices & Passive OS Inventory', sub: 'View', run: () => showView('devices') },
                { label: 'Connections & Active Flows', sub: 'View', run: () => showView('connections') },
                { label: 'AI Analyst Chat', sub: 'View', run: () => { showView('ai'); loadAIStatus(); } },
                { label: 'PCAP Deep Analysis Lab', sub: 'View', run: () => showView('pcap') },
                { label: 'Settings, Rules & Audit Log', sub: 'View', run: () => { showView('settings'); loadSettings(); } },
                { label: 'Toggle Sidebar Menu (Hide / Show)', sub: 'Action · [', run: () => toggleSidebar() },
                { label: 'Pause / Resume Live Capture', sub: 'Action', run: () => togglePause() },
                { label: 'Refresh Threat Intel Feeds (Abuse.ch)', sub: 'Threat Intel', run: () => refreshThreatIntel() },
                { label: 'Clear Active Cross-Filter', sub: 'Filter', run: () => clearGlobalFilter() },
            ];
            if (lastData && lastData.devices) {
                lastData.devices.slice(0, 12).forEach(d => {
                    const os = d.os_guess ? ` · ${d.os_guess}` : '';
                    items.push({
                        label: `Cross-filter host ${d.ip}${os}`,
                        sub: 'Host',
                        run: () => { showView('overview'); setCrossFilter(d.ip); }
                    });
                });
            }
            return items;
        }

        function openCmdPalette() {
            const bd = document.getElementById('cmdBackdrop');
            const inp = document.getElementById('cmdInput');
            if (!bd || !inp) return;
            bd.classList.add('open');
            inp.value = '';
            cmdSelectedIdx = 0;
            renderCmdList();
            setTimeout(() => inp.focus(), 20);
        }

        function closeCmdPalette() {
            const bd = document.getElementById('cmdBackdrop');
            if (bd) bd.classList.remove('open');
        }

        function renderCmdList() {
            const list = document.getElementById('cmdList');
            const q = (document.getElementById('cmdInput')?.value || '').trim().toLowerCase();
            if (!list) return;
            cmdCurrentItems = getCmdItems().filter(it => !q || `${it.label} ${it.sub}`.toLowerCase().includes(q));
            if (cmdSelectedIdx >= cmdCurrentItems.length) cmdSelectedIdx = 0;
            list.innerHTML = cmdCurrentItems.length ? cmdCurrentItems.map((it, idx) => `
                <div class="cmd-item ${idx === cmdSelectedIdx ? 'selected' : ''}" onclick="execCmdItem(${idx})">
                    <span>${escapeHtml(it.label)}</span>
                    <span class="cmd-item-sub">${escapeHtml(it.sub)}</span>
                </div>
            `).join('') : '<div class="empty-state">No matching commands.</div>';
        }

        function execCmdItem(idx) {
            const it = cmdCurrentItems[idx];
            closeCmdPalette();
            if (it && it.run) it.run();
        }

        function matchesFilter(text) {
            const q = (document.getElementById('globalFilter').value || '').trim().toLowerCase();
            return !q || String(text || '').toLowerCase().includes(q);
        }

        function formatBytes(bytes) {
            if (!bytes) return '0 B';
            const k = 1024;
            const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
            const i = Math.min(Math.floor(Math.log(bytes) / Math.log(k)), sizes.length - 1);
            return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
        }

        function formatTime(seconds) {
            const h = Math.floor(seconds / 3600);
            const m = Math.floor((seconds % 3600) / 60);
            const s = Math.floor(seconds % 60);
            return h > 0 ? `${h}h ${m}m` : m > 0 ? `${m}m ${s}s` : `${s}s`;
        }

        function getProtoColor(proto) {
            const c = {
                'HTTPS': '#e5e7eb', 'HTTP': '#ef4444', 'DNS': '#f87171', 'TCP': '#9ca3af',
                'UDP': '#71717a', 'QUIC': '#d4d4d8', 'WireGuard': '#a1a1aa', 'ICMP': '#ef4444',
                'ARP': '#525666', 'OpenVPN': '#22c55e', 'IPSec': '#f59e0b'
            };
            return c[proto] || '#6b7280';
        }

        function getCategoryColor(cat) {
            const c = {
                'Social': '#f87171', 'Streaming': '#fb923c', 'Messaging': '#e5e7eb', 'Gaming': '#ef4444',
                'Tech': '#9ca3af', 'Email': '#f59e0b', 'Finance': '#22c55e', 'Cloud': '#d1d5db',
                'Dev': '#a1a1aa', 'AI': '#f87171', 'VPN': '#22c55e', 'Web': '#ef4444', 'DNS': '#9ca3af'
            };
            return c[cat] || '#525666';
        }

        let peakPps = 0;
        let sessionStartStr = new Date().toISOString().slice(11, 16) + ' UTC';
        let orbState = { nodes: [], alerts: 0, pps: 0, labels: [] };

        function renderHeaderSparks(data) {
            const fillSpark = (id, vals) => {
                const el = document.getElementById(id);
                if (!el) return;
                const bars = el.querySelectorAll('i');
                const max = Math.max(1, ...vals);
                bars.forEach((b, idx) => {
                    const v = vals[idx] ?? 0;
                    const h = Math.max(2, Math.round((v / max) * 14));
                    b.style.height = h + 'px';
                });
            };
            const ppsTail = ppsSeries.slice(-8);
            while (ppsTail.length < 8) ppsTail.unshift(0);
            fillSpark('sparkThroughput', ppsTail.map(v => v + 0.4));
            const devCount = (data.devices || []).length;
            fillSpark('sparkDevices', [2, 3, 5, 4, 6, 7, 8, Math.max(2, devCount)]);
            const alertN = (data.alerts || []).length;
            fillSpark('sparkAlerts', [1, 2, 1, 3, 2, 4, Math.max(1, alertN * 0.7), Math.max(1, alertN)]);
            const pktTail = kbpsSeries.slice(-8);
            while (pktTail.length < 8) pktTail.unshift(0);
            fillSpark('sparkPackets', pktTail.map((v, i) => v + (i + 1) * 0.25));
        }

        function renderProtocolMatrix(protocols) {
            const container = document.getElementById('protoMatrix');
            if (!container) return;
            const sorted = [...(protocols || [])].sort((a, b) => b.count - a.count);
            const total = sorted.reduce((s, p) => s + p.count, 0);
            const meta = document.getElementById('protoMetaCount');
            if (meta) meta.textContent = `${sorted.length} active · ${total.toLocaleString()} pkts`;

            if (!total) {
                container.innerHTML = '<div class="empty-state" style="padding:14px;">Awaiting protocol telemetry...</div>';
                return;
            }
            const top = sorted.slice(0, 6);
            const maxC = Math.max(1, top[0].count);
            const TICKS = 20;
            container.innerHTML = top.map(p => {
                const name = String(p.name || 'OTHER');
                const pct = ((p.count / total) * 100).toFixed(1);
                const isClear = name === 'HTTP' || name === 'ICMP' || name === 'TELNET' || name === 'FTP';
                const isEnc = name === 'HTTPS' || name === 'QUIC' || name === 'WireGuard' || name === 'OpenVPN';
                const filled = Math.max(2, Math.round((p.count / maxC) * TICKS));
                const tickCls = isClear ? 'on-red' : isEnc ? 'on-ok' : (p.count / total > 0.35 ? 'on-red' : 'on-warn');
                const tagCls = isClear ? 'hit' : isEnc ? 'ok' : (p.count / total > 0.35 ? 'hit' : 'watch');
                const tagTxt = isClear ? 'CLEAR' : isEnc ? 'TLS' : (p.count / total > 0.35 ? 'HIGH' : 'WATCH');
                const dotCol = isClear ? '#ef4444' : isEnc ? '#e5e7eb' : '#f59e0b';
                let ticks = '';
                for (let i = 0; i < TICKS; i++) {
                    const h = i < filled ? (5 + ((i * 7 + p.count) % 7)) : 4;
                    ticks += `<i class="${i < filled ? tickCls : ''}" style="height:${h}px"></i>`;
                }
                return `
                    <div class="proto-row" onclick="showView('packets');document.getElementById('pktProto').value='${name}';searchPackets();">
                        <div class="proto-name"><span class="proto-dot" style="background:${dotCol}"></span>${name}</div>
                        <div class="proto-sub">${pct}% · ${p.count}</div>
                        <div class="tick-meter">${ticks}</div>
                        <span class="proto-tag ${tagCls}">${tagTxt}</span>
                    </div>`;
            }).join('');
        }

        function renderHygieneMatrix(hygiene, leaks) {
            const grid = document.getElementById('hygieneDotGrid');
            if (!grid) return;
            const h = hygiene || { encryption_pct: 100, total_leaks: 0 };
            const totalDots = 21;
            const encDots = Math.round((Math.min(100, Math.max(0, Number(h.encryption_pct ?? 100))) / 100) * totalDots);
            const hasLeaks = (h.total_leaks || (leaks || []).length) > 0;
            let html = '';
            for (let i = 0; i < totalDots; i++) {
                const cls = i < encDots ? 'lit' : (hasLeaks ? 'bad' : '');
                html += `<span class="dot-cell ${cls}"></span>`;
            }
            grid.innerHTML = html;
        }

        function renderFlowsMatrix(conns, alerts) {
            const el = document.getElementById('overviewFlowsMatrix');
            if (!el) return;
            const alertIps = new Set();
            (alerts || []).forEach(a => { if (a.src) alertIps.add(a.src); if (a.dst) alertIps.add(a.dst); });
            const list = (conns || []).slice(0, 5);
            if (!list.length) {
                el.innerHTML = '<div class="empty-state" style="padding:18px;">Waiting for active flows...</div>';
                return;
            }
            const maxB = Math.max(1, list[0].bytes || 1);
            el.innerHTML = `<table class="risk-table">
                <thead><tr><th>Flow</th><th>Protocols</th><th>Status</th><th>Load</th></tr></thead>
                <tbody>${list.map(c => {
                    const protos = c.protocols || [];
                    const isClear = protos.some(p => ['HTTP', 'FTP', 'TELNET', 'SMTP'].includes(String(p).toUpperCase()));
                    const isFlagged = alertIps.has(c.src) || alertIps.has(c.dst);
                    const pillCls = isFlagged ? 'crit' : isClear ? 'warn' : 'ok';
                    const pillTxt = isFlagged ? 'alerted' : isClear ? 'cleartext' : 'nominal';
                    const blocks = Math.max(1, Math.min(8, Math.round(((c.bytes || 0) / maxB) * 8)));
                    let segs = '';
                    for (let i = 0; i < 8; i++) {
                        const cls = i < blocks ? (isFlagged ? 'on-red' : isClear ? 'on-soft' : 'on-ok') : '';
                        segs += `<i class="${cls}"></i>`;
                    }
                    return `<tr>
                        <td class="mono"><span style="color:#f3f4f6;">${c.src}</span> <span style="color:#525666;">→</span> <span style="color:#9ca3af;">${c.dst}</span></td>
                        <td class="mono" style="color:#8a8f9e;">${protos.slice(0, 3).join(' / ') || 'IP'}</td>
                        <td><span class="risk-pill ${pillCls}">${pillTxt}</span></td>
                        <td><span class="seg-meter">${segs}</span></td>
                    </tr>`;
                }).join('')}</tbody>
            </table>`;
        }

        function renderFleetNodes(devices, alerts) {
            const el = document.getElementById('overviewFleetGrid');
            if (!el) return;
            const alertIps = new Set();
            (alerts || []).forEach(a => { if (a.src) alertIps.add(a.src); if (a.dst) alertIps.add(a.dst); });
            const list = (devices || []).slice(0, 6);
            if (!list.length) {
                el.innerHTML = '<div class="empty-state" style="grid-column:1/-1;padding:18px;">No hosts discovered yet.</div>';
                return;
            }
            el.innerHTML = list.map(d => {
                const flagged = alertIps.has(d.ip);
                const rawName = String(d.name || d.ip);
                const cleanName = /^Unknown\s*\(/i.test(rawName) ? d.ip : rawName;
                const sub = cleanName === d.ip
                    ? (d.os_guess || (d.vendor ? String(d.vendor).replace(/\s*\([^)]*\)/g, '') : (d.mac || 'active host')))
                    : (d.os_guess ? `${d.ip} · ${d.os_guess}` : d.ip);
                return `<div class="fleet-cell ${flagged ? 'flagged' : ''}" onclick="setCrossFilter('${d.ip}')" title="${rawName} · ${d.ip}${d.os_guess ? ' · ' + d.os_guess : ''} (click to cross-filter)">
                    <div style="min-width:0;">
                        <div class="fleet-cell-name">${cleanName}</div>
                        <div class="fleet-cell-sub">${sub}</div>
                    </div>
                    <span class="fleet-status-dot">${flagged ? '!' : '✓'}</span>
                </div>`;
            }).join('');
        }

        const HM_VECTORS = [
            { code: 'VOL', name: 'Traffic Volume', desc: 'Packet share & sustained throughput on this protocol.' },
            { code: 'PRT', name: 'Port Surface', desc: 'Distinct destination ports & exposed services observed.' },
            { code: 'CLR', name: 'Cleartext Exposure', desc: 'Unencrypted payload or legacy plaintext protocol usage.' },
            { code: 'ALR', name: 'Active Alerts', desc: 'Detection rules triggered involving this protocol layer.' },
            { code: 'SCN', name: 'Recon / Scanning', desc: 'Port sweeps, SYN probes, or host discovery activity.' },
            { code: 'EXF', name: 'Data Transfer', desc: 'Outbound byte concentration & potential exfiltration.' },
            { code: 'TUN', name: 'Tunneling / C2', desc: 'Long DNS labels, beaconing cadence, or covert channels.' },
            { code: 'CRD', name: 'Credential Risk', desc: 'Cleartext auth headers, weak auth, or token leakage.' },
            { code: 'LAT', name: 'Lateral Movement', desc: 'East-west internal host-to-host flow fan-out.' },
            { code: 'RSK', name: 'Composite Risk', desc: 'Combined exposure posture score for this protocol.' }
        ];
        let hmCellMeta = {};

        function showHmTooltip(e, key) {
            const tt = document.getElementById('hmTooltip');
            const m = hmCellMeta[key];
            if (!tt || !m) return;
            const sevCls = m.lvl >= 4 ? 'badge-rose' : m.lvl === 3 ? 'badge-amber' : 'badge-emerald';
            const sevTxt = m.lvl >= 5 ? 'CRITICAL' : m.lvl === 4 ? 'HIGH' : m.lvl === 3 ? 'ELEVATED' : m.lvl >= 1 ? 'LOW' : 'IDLE';
            tt.className = 'hm-tooltip' + (m.lvl < 3 ? ' low' : '');
            tt.innerHTML = `
                <div class="hm-tt-head">
                    <span class="hm-tt-title">${m.proto} · ${m.vec.name}</span>
                    <span class="badge ${sevCls}">${sevTxt}</span>
                </div>
                <div class="hm-tt-desc">${m.vec.desc}</div>
                <div class="hm-tt-grid">
                    <div class="hm-tt-kv">Packets: <b>${m.pkts}</b> (${m.share}%)</div>
                    <div class="hm-tt-kv">Score: <b>${m.score}/100</b></div>
                    <div class="hm-tt-kv">Flows: <b>${m.flows}</b></div>
                    <div class="hm-tt-kv">Alerts: <b>${m.alerts}</b></div>
                    <div class="hm-tt-kv">Ports: <b>${m.ports}</b></div>
                    <div class="hm-tt-kv">Leaks: <b>${m.leaks}</b></div>
                </div>
                <div class="hm-tt-foot">${m.alerts > 0 ? 'Click to inspect alerts →' : 'Click to filter packets →'}</div>
            `;
            tt.style.display = 'block';
            positionHmTooltip(e);
        }

        function positionHmTooltip(e) {
            const tt = document.getElementById('hmTooltip');
            if (!tt || tt.style.display === 'none') return;
            const w = tt.offsetWidth || 242;
            const h = tt.offsetHeight || 126;
            const left = (e.clientX + 16 + w > window.innerWidth - 10) ? Math.max(8, e.clientX - w - 14) : e.clientX + 14;
            const top = Math.max(8, Math.min(window.innerHeight - h - 10, e.clientY - h / 2));
            tt.style.left = left + 'px';
            tt.style.top = top + 'px';
        }

        function hideHmTooltip() {
            const tt = document.getElementById('hmTooltip');
            if (tt) tt.style.display = 'none';
        }

        function clickHmCell(key) {
            const m = hmCellMeta[key];
            hideHmTooltip();
            if (!m) return;
            if (m.alerts > 0 && (m.vec.code === 'ALR' || m.vec.code === 'SCN' || m.vec.code === 'CRD')) {
                showView('detections');
                return;
            }
            const protoMap = { TLS: 'HTTPS', ALT: 'ICMP' };
            const targetProto = protoMap[m.proto] || m.proto;
            showView('packets');
            const sel = document.getElementById('pktProto');
            if (sel) { sel.value = targetProto; searchPackets(); }
        }

        function renderAttackSurface(data) {
            const el = document.getElementById('attackSurfaceGrid');
            if (!el) return;
            const rows = ['TCP', 'HTTP', 'DNS', 'TLS', 'UDP', 'ALT'];
            const protoMap = {};
            (data.protocols || []).forEach(p => { protoMap[String(p.name).toUpperCase()] = p.count; });
            const total = Math.max(1, Object.values(protoMap).reduce((s, v) => s + v, 0));
            const alerts = data.alerts || [];
            const leaks = data.secret_leaks || [];
            const conns = data.top_connections || [];
            hmCellMeta = {};

            el.innerHTML = rows.map(r => {
                const matchP = p => {
                    const u = String(p || '').toUpperCase();
                    if (r === 'TLS') return u === 'HTTPS' || u === 'QUIC' || u === 'TLS';
                    if (r === 'ALT') return u === 'ICMP' || u === 'ARP';
                    return u === r;
                };
                const count = r === 'TLS' ? (protoMap['HTTPS'] || 0) + (protoMap['QUIC'] || 0)
                    : r === 'ALT' ? (protoMap['ICMP'] || 0) + (protoMap['ARP'] || 0)
                    : (protoMap[r] || 0);
                const share = ((count / total) * 100).toFixed(1);
                const rowConns = conns.filter(c => (c.protocols || []).some(matchP));
                const portSet = new Set();
                rowConns.forEach(c => (c.ports || []).forEach(pt => portSet.add(pt)));
                const rowAlerts = alerts.filter(a => {
                    const txt = `${a.title || ''} ${a.message || ''} ${a.rule_id || ''}`.toUpperCase();
                    return r === 'TCP' ? (txt.includes('TCP') || txt.includes('SYN') || txt.includes('CLEARTEXT') || txt.includes('PORT'))
                        : r === 'HTTP' ? (txt.includes('HTTP') || txt.includes('CRED') || txt.includes('AUTH'))
                        : r === 'DNS' ? (txt.includes('DNS') || txt.includes('DGA') || txt.includes('TUNNEL'))
                        : r === 'TLS' ? (txt.includes('TLS') || txt.includes('JA3') || txt.includes('SSL'))
                        : r === 'ALT' ? (txt.includes('ARP') || txt.includes('ICMP') || txt.includes('SPOOF'))
                        : txt.includes('UDP');
                });
                const rowLeaks = leaks.filter(l => matchP(l.protocol) || (r === 'TCP' && ['FTP', 'TELNET', 'SMTP'].includes(String(l.protocol || '').toUpperCase())));
                const isClearProto = r === 'HTTP' || r === 'ALT';

                const scores = [
                    Math.min(100, Math.round((count / total) * 160)), // VOL
                    Math.min(100, portSet.size * 18 + (count > 0 ? 15 : 0)), // PRT
                    isClearProto ? (count > 0 ? 78 : 10) : (rowLeaks.length ? 85 : (r === 'TLS' ? 8 : 25)), // CLR
                    Math.min(100, rowAlerts.length * 24), // ALR
                    r === 'TCP' ? Math.min(100, rowAlerts.filter(a => /scan|syn/i.test(a.title || '')).length * 45 + (count > 0 ? 25 : 0)) : (count > 0 ? 18 : 0), // SCN
                    Math.min(100, rowConns.length * 16 + Math.round((count / total) * 55)), // EXF
                    r === 'DNS' ? Math.min(100, rowAlerts.length * 38 + (count > 0 ? 22 : 0)) : (count > 0 ? 15 : 0), // TUN
                    Math.min(100, rowLeaks.length * 35 + (r === 'HTTP' && count > 0 ? 40 : 0)), // CRD
                    Math.min(100, rowConns.length * 14 + (r === 'ALT' && rowAlerts.length ? 65 : 0)), // LAT
                    Math.min(100, Math.round((rowAlerts.length * 22) + (rowLeaks.length * 25) + ((count / total) * 50) + (isClearProto && count > 0 ? 20 : 0))) // RSK
                ];

                let cells = '';
                scores.forEach((sc, cIdx) => {
                    const lvl = sc >= 78 ? 5 : sc >= 56 ? 4 : sc >= 34 ? 3 : sc >= 16 ? 2 : sc > 0 ? 1 : 0;
                    const key = `${r}_${cIdx}`;
                    hmCellMeta[key] = {
                        proto: r, vec: HM_VECTORS[cIdx], score: sc, lvl,
                        pkts: count, share, flows: rowConns.length,
                        alerts: rowAlerts.length, leaks: rowLeaks.length,
                        ports: portSet.size ? [...portSet].slice(0, 4).join(', ') : '—'
                    };
                    cells += `<div class="hm-cell ${lvl ? 'l' + lvl : ''}" onmouseenter="showHmTooltip(event,'${key}')" onmousemove="positionHmTooltip(event)" onmouseleave="hideHmTooltip()" onclick="clickHmCell('${key}')"></div>`;
                });
                return `<div class="hm-row"><span class="hm-lbl">${r}</span><div class="hm-cells">${cells}</div></div>`;
            }).join('');
        }

        function renderPostureRings(data) {
            const el = document.getElementById('postureRings');
            if (!el) return;
            const h = data.hygiene || { encryption_pct: 100, total_leaks: 0 };
            const totalFlows = Math.max(1, (data.top_connections || []).length);
            const alertCount = (data.alerts || []).length;
            const cleanFlowPct = Math.max(0, Math.min(100, Math.round(((totalFlows - Math.min(totalFlows, alertCount)) / totalFlows) * 100)));
            const rulesLoaded = (data.detections || {}).rules_loaded ?? 0;
            const rulePct = Math.min(100, Math.round((rulesLoaded / Math.max(18, rulesLoaded || 18)) * 100));
            const hygienePct = Math.max(0, Math.min(100, Math.round(Number(h.encryption_pct ?? 100))));
            const leakFreePct = (h.total_leaks || 0) === 0 ? 100 : Math.max(12, 100 - (h.total_leaks * 15));
            const items = [
                { lbl: 'TLS Ratio', pct: hygienePct, hot: hygienePct < 70 },
                { lbl: 'Clean Flows', pct: cleanFlowPct, hot: cleanFlowPct < 70 },
                { lbl: 'Leak Free', pct: leakFreePct, hot: leakFreePct < 80 },
                { lbl: 'Rules Active', pct: rulePct, hot: false }
            ];
            const C = 2 * Math.PI * 27;
            el.innerHTML = items.map(it => {
                const off = (C * (1 - it.pct / 100)).toFixed(1);
                const stroke = it.hot ? '#ef4444' : (it.pct >= 85 ? '#22c55e' : '#e5e7eb');
                return `<div class="ring-item">
                    <div class="ring-svg-wrap">
                        <svg viewBox="0 0 68 68" width="68" height="68">
                            <circle cx="34" cy="34" r="27" fill="none" stroke="#181a23" stroke-width="4.5"/>
                            <circle cx="34" cy="34" r="27" fill="none" stroke="${stroke}" stroke-width="4.5"
                                stroke-linecap="round" stroke-dasharray="${C.toFixed(1)}" stroke-dashoffset="${off}"
                                transform="rotate(-90 34 34)"/>
                        </svg>
                        <div class="ring-val">${it.pct}%</div>
                    </div>
                    <div class="ring-lbl">${it.lbl}</div>
                </div>`;
            }).join('');
        }

        function renderHandshakeStrip(packets) {
            const laneTls = document.getElementById('hsLaneTls');
            const laneDns = document.getElementById('hsLaneDns');
            const laneClear = document.getElementById('hsLaneClear');
            const wave = document.getElementById('handshakeWave');
            if (!laneTls || !wave) return;

            const recent = (packets || []).slice(-45);
            const tlsPills = [], dnsPills = [], clrPills = [];
            recent.forEach((p, idx) => {
                const left = ((idx / Math.max(1, recent.length)) * 94).toFixed(1);
                const w = Math.max(1.2, Math.min(5.5, (Number(p.size || 64) / 300) * 3.2)).toFixed(1);
                const proto = String(p.protocol || '').toUpperCase();
                if (proto === 'HTTPS' || proto === 'QUIC' || proto === 'WIREGUARD') {
                    tlsPills.push(`<span class="hs-pill tls" style="left:${left}%;width:${w}%;"></span>`);
                } else if (proto === 'DNS' || proto === 'ARP' || proto === 'ICMP') {
                    dnsPills.push(`<span class="hs-pill" style="left:${left}%;width:${w}%;"></span>`);
                } else {
                    const isHot = proto === 'HTTP' || proto === 'FTP' || proto === 'TELNET';
                    clrPills.push(`<span class="hs-pill ${isHot ? 'hot' : ''}" style="left:${left}%;width:${w}%;"></span>`);
                }
            });
            laneTls.innerHTML = tlsPills.join('');
            laneDns.innerHTML = dnsPills.join('');
            laneClear.innerHTML = clrPills.join('');

            // Bottom live crimson waveform
            const pts = [];
            const W = 900, H = 18;
            const steps = 60;
            const src = ppsSeries.length ? ppsSeries : [0, 0];
            const maxV = Math.max(5, ...src);
            for (let i = 0; i <= steps; i++) {
                const x = (i / steps) * W;
                const sIdx = Math.floor((i / steps) * (src.length - 1));
                const base = (src[sIdx] || 0) / maxV;
                const jitter = Math.sin(i * 0.75 + recent.length) * 0.14;
                const y = H - 4 - Math.max(0.05, Math.min(0.92, base * 0.75 + 0.18 + jitter)) * (H - 6);
                pts.push(`${x.toFixed(1)},${y.toFixed(1)}`);
            }
            wave.innerHTML = `
                <defs><linearGradient id="hsGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stop-color="#ef4444" stop-opacity="0.28"/>
                    <stop offset="100%" stop-color="#ef4444" stop-opacity="0"/>
                </linearGradient></defs>
                <polygon points="0,${H} ${pts.join(' ')} ${W},${H}" fill="url(#hsGrad)"/>
                <polyline points="${pts.join(' ')}" fill="none" stroke="#ef4444" stroke-width="1.3" stroke-opacity="0.85"/>`;
        }

        // ---- 05 WIRE TOPOLOGY: CINEMATIC GALACTIC NETWORK & SHOOTING-STAR DATA STREAM ----
        (function initTopologyOrb() {
            const canvas = document.getElementById('topologyCanvas');
            if (!canvas) return;
            const ctx = canvas.getContext('2d');

            // 1. Deep-space 3-layer parallax starfield
            const stars = Array.from({ length: 260 }, () => ({
                x: Math.random(),
                y: Math.random(),
                r: 0.35 + Math.pow(Math.random(), 2.3) * 1.75,
                phase: Math.random() * Math.PI * 2,
                speed: 0.015 + Math.random() * 0.045,
                flare: Math.random() < 0.055,
                tint: Math.random() < 0.24 ? '#fda4af' : (Math.random() < 0.2 ? '#c7d2fe' : '#f8fafc')
            }));

            // 2. 4-Arm Logarithmic Spiral Galaxy (560 stars + 28 glowing spiral nebula knots)
            const ARMS = 4;
            const galaxyStars = [];
            for (let i = 0; i < 560; i++) {
                const arm = i % ARMS;
                const dist = Math.pow(Math.random(), 0.78);
                const baseAngle = (arm / ARMS) * Math.PI * 2 + dist * 4.8;
                const scatter = (Math.random() - 0.5) * (0.22 + dist * 0.62);
                const radialJitter = (Math.random() - 0.5) * 0.12;
                const huePick = Math.random();
                galaxyStars.push({
                    angle: baseAngle + scatter,
                    dist: Math.max(0.025, Math.min(1.12, dist + radialJitter)),
                    zOff: (Math.random() - 0.5) * 0.1 * (1 - dist * 0.45),
                    size: (0.65 + Math.random() * 1.7) * (1.28 - dist * 0.45),
                    color: dist < 0.25 ? 'core' : (huePick < 0.58 ? 'crimson' : (huePick < 0.8 ? 'star' : 'violet')),
                    twinkle: Math.random() * Math.PI * 2
                });
            }
            const nebulaKnots = [];
            for (let i = 0; i < 28; i++) {
                const arm = i % ARMS;
                const dist = 0.18 + (i / 28) * 0.76;
                nebulaKnots.push({
                    angle: (arm / ARMS) * Math.PI * 2 + dist * 4.8 + (Math.random() - 0.5) * 0.2,
                    dist,
                    rad: 0.16 + Math.random() * 0.14,
                    isViolet: i % 5 === 0
                });
            }

            // 3. Background shooting stars (deep-space meteors)
            const meteors = [];
            function spawnMeteor(w, h) {
                const fromLeft = Math.random() < 0.55;
                const sx = fromLeft ? Math.random() * w * 0.65 : w * (0.35 + Math.random() * 0.65);
                const sy = Math.random() * h * 0.42;
                const ang = fromLeft ? (0.32 + Math.random() * 0.48) : (Math.PI - 0.32 - Math.random() * 0.48);
                const spd = 6.5 + Math.random() * 7.5;
                meteors.push({
                    x: sx, y: sy,
                    vx: Math.cos(ang) * spd,
                    vy: Math.sin(ang) * spd,
                    life: 1.0,
                    decay: 0.018 + Math.random() * 0.018,
                    len: 42 + Math.random() * 58,
                    hot: Math.random() < 0.45
                });
            }

            // 4. Network data comets + trailing sparkle embers + Attack Theater shockwaves
            const comets = [];
            const embers = [];
            const shockwaves = [];
            window.attackTheaterFire = function(srcIp, dstIp, isThreat) {
                if (!lastHostPts.length) return;
                const cx = canvas.clientWidth * 0.5;
                const cy = canvas.clientHeight * 0.5;
                const a = lastHostPts.find(n => n.device && n.device.ip === srcIp) || lastHostPts[Math.floor(Math.random() * lastHostPts.length)];
                let b = lastHostPts.find(n => n.device && n.device.ip === dstIp);
                if (!b || b === a) b = lastHostPts[(lastHostPts.indexOf(a) + 1) % lastHostPts.length] || { x: cx, y: cy };
                const mx = (a.x + b.x) * 0.5 + (cx - (a.x + b.x) * 0.5) * 0.35 + (Math.random() - 0.5) * 38;
                const my = (a.y + b.y) * 0.5 + (cy - (a.y + b.y) * 0.5) * 0.35 + (Math.random() - 0.5) * 38;
                comets.push({
                    x0: a.x, y0: a.y, cpx: mx, cpy: my, x1: b.x, y1: b.y,
                    t: 0,
                    speed: isThreat ? 0.032 : 0.024,
                    hot: !!isThreat,
                    theater: true,
                    trail: []
                });
                if (isThreat) {
                    shockwaves.push({ x: b.x, y: b.y, r: 4, maxR: 46, life: 1.0 });
                }
            };
            function spawnComet(nodes, cx, cy) {
                if (nodes.length < 2) return;
                const a = nodes[Math.floor(Math.random() * nodes.length)];
                let b = nodes[Math.floor(Math.random() * nodes.length)];
                if (b === a) b = nodes[(nodes.indexOf(a) + 1) % nodes.length];
                const mx = (a.x + b.x) * 0.5 + (cx - (a.x + b.x) * 0.5) * 0.4 + (Math.random() - 0.5) * 48;
                const my = (a.y + b.y) * 0.5 + (cy - (a.y + b.y) * 0.5) * 0.4 + (Math.random() - 0.5) * 48;
                comets.push({
                    x0: a.x, y0: a.y, cpx: mx, cpy: my, x1: b.x, y1: b.y,
                    t: 0,
                    speed: 0.013 + Math.random() * 0.018,
                    hot: a.flagged || b.flagged || Math.random() < 0.55,
                    trail: []
                });
            }

            let t = 0;
            let mouseX = -999, mouseY = -999;
            let lastHostPts = [];
            let hoveredNode = null;
            const tooltipEl = document.getElementById('orbTooltip');

            canvas.addEventListener('mousemove', e => {
                const rect = canvas.getBoundingClientRect();
                mouseX = e.clientX - rect.left;
                mouseY = e.clientY - rect.top;
            });
            canvas.addEventListener('mouseleave', () => {
                mouseX = -999;
                mouseY = -999;
                hoveredNode = null;
                canvas.style.cursor = 'default';
                if (tooltipEl) tooltipEl.style.display = 'none';
            });
            canvas.addEventListener('click', () => {
                if (hoveredNode && hoveredNode.device && hoveredNode.device.ip) {
                    const ip = hoveredNode.device.ip;
                    showView('packets');
                    const srcEl = document.getElementById('pktSrc');
                    if (srcEl) { srcEl.value = ip; searchPackets(); }
                }
            });

            function resize() {
                const rect = canvas.parentElement.getBoundingClientRect();
                const dpr = Math.min(window.devicePixelRatio || 1, 1.5);
                canvas.width = Math.max(280, Math.floor(rect.width * dpr));
                canvas.height = Math.max(220, Math.floor(rect.height * dpr));
                ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
            }
            window.addEventListener('resize', resize);
            resize();

            function draw() {
                const w = canvas.clientWidth || 440;
                const h = canvas.clientHeight || 320;
                const cx = w * 0.5;
                const cy = h * 0.5;
                const R = Math.min(w, h) * 0.44;
                const tiltY = 0.52;
                const rotZ = -0.26;
                const cosR = Math.cos(rotZ), sinR = Math.sin(rotZ);

                t += 0.0042 + Math.min(0.009, (orbState.pps || 0) * 0.00016);

                // Deep cosmic gradient backdrop
                const bg = ctx.createRadialGradient(cx, cy, R * 0.04, cx, cy, Math.max(w, h) * 0.8);
                bg.addColorStop(0, '#1c080e');
                bg.addColorStop(0.32, '#100712');
                bg.addColorStop(0.68, '#06060b');
                bg.addColorStop(1, '#030305');
                ctx.fillStyle = bg;
                ctx.fillRect(0, 0, w, h);

                // Background cosmic nebula haze
                const drawNebula = (ox, oy, rad, c0, c1) => {
                    const nx = cx + ox * R + Math.sin(t * 0.4 + ox) * 9;
                    const ny = cy + oy * R + Math.cos(t * 0.32 + oy) * 7;
                    const g = ctx.createRadialGradient(nx, ny, 2, nx, ny, rad * R);
                    g.addColorStop(0, c0);
                    g.addColorStop(0.5, c1);
                    g.addColorStop(1, 'rgba(0,0,0,0)');
                    ctx.fillStyle = g;
                    ctx.beginPath();
                    ctx.arc(nx, ny, rad * R, 0, Math.PI * 2);
                    ctx.fill();
                };
                drawNebula(-0.34, -0.2, 1.0, 'rgba(220, 38, 38, 0.16)', 'rgba(127, 29, 29, 0.05)');
                drawNebula(0.4, 0.24, 0.92, 'rgba(190, 24, 93, 0.12)', 'rgba(67, 56, 202, 0.045)');
                drawNebula(0.15, -0.36, 0.78, 'rgba(99, 102, 241, 0.09)', 'rgba(15, 23, 42, 0.02)');

                // Background twinkling starfield with diffraction spikes
                for (let i = 0; i < stars.length; i++) {
                    const s = stars[i];
                    const sx = s.x * w;
                    const sy = s.y * h;
                    const tw = 0.4 + 0.6 * Math.sin(t * 14 * s.speed + s.phase);
                    ctx.globalAlpha = tw * 0.88;
                    ctx.fillStyle = s.tint;
                    ctx.beginPath();
                    ctx.arc(sx, sy, s.r, 0, Math.PI * 2);
                    ctx.fill();
                    if (s.flare && tw > 0.7) {
                        ctx.strokeStyle = s.tint;
                        ctx.lineWidth = 0.65;
                        const fl = s.r * 4.4;
                        ctx.beginPath();
                        ctx.moveTo(sx - fl, sy); ctx.lineTo(sx + fl, sy);
                        ctx.moveTo(sx, sy - fl); ctx.lineTo(sx, sy + fl);
                        ctx.stroke();
                    }
                }
                ctx.globalAlpha = 1;

                // Tactical HUD corner brackets & astrolabe polar rings
                ctx.strokeStyle = 'rgba(239, 68, 68, 0.28)';
                ctx.lineWidth = 1;
                const b = 10, pad = 8;
                ctx.beginPath();
                ctx.moveTo(pad, pad + b); ctx.lineTo(pad, pad); ctx.lineTo(pad + b, pad);
                ctx.moveTo(w - pad - b, pad); ctx.lineTo(w - pad, pad); ctx.lineTo(w - pad, pad + b);
                ctx.moveTo(pad, h - pad - b); ctx.lineTo(pad, h - pad); ctx.lineTo(pad + b, h - pad);
                ctx.moveTo(w - pad - b, h - pad); ctx.lineTo(w - pad, h - pad); ctx.lineTo(w - pad, h - pad - b);
                ctx.stroke();

                ctx.save();
                ctx.translate(cx, cy);
                ctx.rotate(rotZ);
                // Outer & inner tilted astrolabe rings
                ctx.strokeStyle = 'rgba(239, 68, 68, 0.2)';
                ctx.lineWidth = 0.9;
                ctx.beginPath();
                ctx.ellipse(0, 0, R * 1.07, R * 1.07 * tiltY, 0, 0, Math.PI * 2);
                ctx.stroke();
                ctx.setLineDash([2, 6]);
                ctx.strokeStyle = 'rgba(255, 255, 255, 0.1)';
                ctx.beginPath();
                ctx.ellipse(0, 0, R * 0.72, R * 0.72 * tiltY, 0, 0, Math.PI * 2);
                ctx.stroke();
                ctx.setLineDash([]);

                // Rotating radar sweep wedge across galactic disc
                const sweepAng = t * 1.4;
                ctx.save();
                ctx.scale(1, tiltY);
                const sweepGrad = ctx.createRadialGradient(0, 0, 4, 0, 0, R * 1.06);
                sweepGrad.addColorStop(0, 'rgba(239, 68, 68, 0.14)');
                sweepGrad.addColorStop(0.7, 'rgba(239, 68, 68, 0.04)');
                sweepGrad.addColorStop(1, 'rgba(239, 68, 68, 0)');
                ctx.fillStyle = sweepGrad;
                ctx.beginPath();
                ctx.moveTo(0, 0);
                ctx.arc(0, 0, R * 1.06, sweepAng - 0.55, sweepAng);
                ctx.closePath();
                ctx.fill();
                ctx.strokeStyle = 'rgba(248, 113, 113, 0.28)';
                ctx.lineWidth = 0.9;
                ctx.beginPath();
                ctx.moveTo(0, 0);
                ctx.lineTo(Math.cos(sweepAng) * R * 1.06, Math.sin(sweepAng) * R * 1.06);
                ctx.stroke();
                ctx.restore();
                ctx.restore();

                // Additive optical bloom pass: spiral nebula knots, 4-arm stars, galactic core, comets
                ctx.save();
                ctx.globalCompositeOperation = 'lighter';

                // Luminous gas knots curling along spiral arms
                for (let i = 0; i < nebulaKnots.length; i++) {
                    const nk = nebulaKnots[i];
                    const a = nk.angle + t * (0.42 + (1 - nk.dist) * 0.45);
                    const gx = Math.cos(a) * nk.dist * R;
                    const gy = Math.sin(a) * nk.dist * R * tiltY;
                    const sx = cx + gx * cosR - gy * sinR;
                    const sy = cy + gx * sinR + gy * cosR;
                    const kr = nk.rad * R;
                    const g = ctx.createRadialGradient(sx, sy, 1, sx, sy, kr);
                    if (nk.isViolet) {
                        g.addColorStop(0, 'rgba(139, 92, 246, 0.075)');
                        g.addColorStop(1, 'rgba(0,0,0,0)');
                    } else {
                        g.addColorStop(0, 'rgba(239, 68, 68, 0.095)');
                        g.addColorStop(0.5, 'rgba(190, 24, 93, 0.035)');
                        g.addColorStop(1, 'rgba(0,0,0,0)');
                    }
                    ctx.fillStyle = g;
                    ctx.beginPath();
                    ctx.arc(sx, sy, kr, 0, Math.PI * 2);
                    ctx.fill();
                }

                // 560 Spiral Galaxy Stars
                for (let i = 0; i < galaxyStars.length; i++) {
                    const gs = galaxyStars[i];
                    const a = gs.angle + t * (0.42 + (1 - gs.dist) * 0.55);
                    const gx = Math.cos(a) * gs.dist * R;
                    const gy = Math.sin(a) * gs.dist * R * tiltY + gs.zOff * R;
                    const sx = cx + gx * cosR - gy * sinR;
                    const sy = cy + gx * sinR + gy * cosR;
                    const tw = 0.65 + 0.35 * Math.sin(t * 9 + gs.twinkle);
                    const alpha = (0.16 + (1 - gs.dist) * 0.6) * tw;
                    if (gs.color === 'core') {
                        ctx.fillStyle = `rgba(255, 237, 213, ${(alpha * 0.95).toFixed(2)})`;
                    } else if (gs.color === 'crimson') {
                        ctx.fillStyle = `rgba(244, 63, 94, ${alpha.toFixed(2)})`;
                    } else if (gs.color === 'violet') {
                        ctx.fillStyle = `rgba(167, 139, 250, ${(alpha * 0.72).toFixed(2)})`;
                    } else {
                        ctx.fillStyle = `rgba(226, 232, 240, ${(alpha * 0.85).toFixed(2)})`;
                    }
                    ctx.beginPath();
                    ctx.arc(sx, sy, gs.size, 0, Math.PI * 2);
                    ctx.fill();
                }

                // Radiant Galactic Core + Accretion Halo
                const coreGlow = ctx.createRadialGradient(cx, cy, 1, cx, cy, R * 0.44);
                coreGlow.addColorStop(0, 'rgba(255, 255, 255, 0.98)');
                coreGlow.addColorStop(0.12, 'rgba(254, 215, 170, 0.75)');
                coreGlow.addColorStop(0.32, 'rgba(239, 68, 68, 0.36)');
                coreGlow.addColorStop(0.68, 'rgba(159, 18, 57, 0.10)');
                coreGlow.addColorStop(1, 'rgba(0, 0, 0, 0)');
                ctx.fillStyle = coreGlow;
                ctx.beginPath();
                ctx.arc(cx, cy, R * 0.44, 0, Math.PI * 2);
                ctx.fill();

                // Orbiting live host constellation nodes
                const rawNodes = (orbState.nodes || []).slice(0, 12);
                const nodeCount = Math.max(5, rawNodes.length);
                const hostPts = [];
                for (let i = 0; i < nodeCount; i++) {
                    const d = rawNodes[i];
                    const ringR = (0.4 + ((i * 37) % 54) / 100) * R;
                    const ang = (i / nodeCount) * Math.PI * 2 + t * (0.25 + (i % 3) * 0.07);
                    const gx = Math.cos(ang) * ringR;
                    const gy = Math.sin(ang) * ringR * tiltY;
                    const sx = cx + gx * cosR - gy * sinR;
                    const sy = cy + gx * sinR + gy * cosR;
                    const flagged = !!(d && orbState.alertIps && orbState.alertIps.has(d.ip));
                    hostPts.push({ x: sx, y: sy, flagged, ip: d ? d.ip : null, device: d || null });
                }
                lastHostPts = hostPts;

                // Hover hit-testing
                hoveredNode = null;
                let bestDist = 20;
                if (mouseX >= 0 && mouseY >= 0) {
                    for (let i = 0; i < hostPts.length; i++) {
                        const hp = hostPts[i];
                        if (!hp.device) continue;
                        const dist = Math.hypot(hp.x - mouseX, hp.y - mouseY);
                        if (dist < bestDist) { bestDist = dist; hoveredNode = hp; }
                    }
                }
                canvas.style.cursor = hoveredNode ? 'pointer' : 'default';
                if (tooltipEl) {
                    if (hoveredNode && hoveredNode.device) {
                        const d = hoveredNode.device;
                        const rawNm = String(d.name || d.ip);
                        const cleanNm = /^Unknown\s*\(/i.test(rawNm) ? '' : rawNm;
                        const vendor = d.vendor ? String(d.vendor).replace(/\s*\([^)]*\)/g, '') : '';
                        const alertInfo = orbState.alertByIp && orbState.alertByIp[d.ip];
                        tooltipEl.className = 'orb-tooltip' + (hoveredNode.flagged ? '' : ' clean');
                        tooltipEl.innerHTML = `
                            <div class="orb-tt-head">
                                <span class="orb-tt-ip">${d.ip}</span>
                                <span class="badge ${hoveredNode.flagged ? 'badge-rose' : 'badge-emerald'}">${hoveredNode.flagged ? 'ALERTED' : (d.status || 'ACTIVE')}</span>
                            </div>
                            ${cleanNm ? `<div class="orb-tt-row">Host: <b>${cleanNm}</b></div>` : ''}
                            ${d.mac ? `<div class="orb-tt-row">MAC: <b>${d.mac}</b>${vendor ? ' · ' + vendor : ''}</div>` : ''}
                            <div class="orb-tt-row">Traffic: <b>↑ ${formatBytes(d.bytes_sent || 0)}</b> · <b>↓ ${formatBytes(d.bytes_received || 0)}</b></div>
                            ${alertInfo ? `<div class="orb-tt-alert">▲ ${alertInfo}</div>` : '<div class="orb-tt-row" style="margin-top:4px;color:#7c8194;">Click to filter packets →</div>'}
                        `;
                        tooltipEl.style.display = 'block';
                        const ttW = tooltipEl.offsetWidth || 210;
                        const ttH = tooltipEl.offsetHeight || 90;
                        const left = (hoveredNode.x + 16 + ttW > w - 8) ? Math.max(8, hoveredNode.x - ttW - 14) : hoveredNode.x + 14;
                        const top = Math.max(8, Math.min(h - ttH - 12, hoveredNode.y - ttH / 2));
                        tooltipEl.style.left = left + 'px';
                        tooltipEl.style.top = top + 'px';
                    } else {
                        tooltipEl.style.display = 'none';
                    }
                }

                // Curved constellation energy conduits
                for (let i = 0; i < hostPts.length; i++) {
                    const p = hostPts[i];
                    const next = hostPts[(i + 1) % hostPts.length];
                    ctx.strokeStyle = p.flagged ? 'rgba(239, 68, 68, 0.24)' : 'rgba(226, 232, 240, 0.08)';
                    ctx.lineWidth = p.flagged ? 0.9 : 0.55;
                    ctx.beginPath();
                    ctx.moveTo(cx, cy);
                    ctx.quadraticCurveTo((cx + p.x) * 0.5, (cy + p.y) * 0.5 - 10, p.x, p.y);
                    ctx.stroke();

                    ctx.strokeStyle = 'rgba(255, 255, 255, 0.05)';
                    ctx.lineWidth = 0.5;
                    ctx.beginPath();
                    ctx.moveTo(p.x, p.y);
                    ctx.lineTo(next.x, next.y);
                    ctx.stroke();
                }

                // Shooting-star network data comets + ember trails
                if (comets.length < 8 && Math.random() < (0.075 + Math.min(0.08, (orbState.pps || 0) * 0.002))) {
                    spawnComet(hostPts, cx, cy);
                }
                for (let i = comets.length - 1; i >= 0; i--) {
                    const c = comets[i];
                    c.t += c.speed;
                    const u = Math.min(1, c.t);
                    const inv = 1 - u;
                    const px = inv * inv * c.x0 + 2 * inv * u * c.cpx + u * u * c.x1;
                    const py = inv * inv * c.y0 + 2 * inv * u * c.cpy + u * u * c.y1;
                    c.trail.push({ x: px, y: py });
                    if (c.trail.length > 22) c.trail.shift();

                    if (Math.random() < 0.45 && embers.length < 80) {
                        embers.push({
                            x: px, y: py,
                            vx: (Math.random() - 0.5) * 0.6,
                            vy: (Math.random() - 0.5) * 0.6,
                            life: 0.9,
                            hot: c.hot
                        });
                    }

                    for (let j = 1; j < c.trail.length; j++) {
                        const frac = j / c.trail.length;
                        ctx.strokeStyle = c.hot
                            ? `rgba(255, 78, 78, ${(frac * 0.9).toFixed(2)})`
                            : `rgba(224, 242, 254, ${(frac * 0.85).toFixed(2)})`;
                        ctx.lineWidth = frac * 2.6;
                        ctx.beginPath();
                        ctx.moveTo(c.trail[j - 1].x, c.trail[j - 1].y);
                        ctx.lineTo(c.trail[j].x, c.trail[j].y);
                        ctx.stroke();
                    }
                    ctx.fillStyle = '#ffffff';
                    ctx.beginPath();
                    ctx.arc(px, py, 2.3, 0, Math.PI * 2);
                    ctx.fill();
                    const headGlow = ctx.createRadialGradient(px, py, 0.5, px, py, 10);
                    headGlow.addColorStop(0, c.hot ? 'rgba(255, 85, 85, 0.9)' : 'rgba(186, 230, 253, 0.85)');
                    headGlow.addColorStop(1, 'rgba(0,0,0,0)');
                    ctx.fillStyle = headGlow;
                    ctx.beginPath();
                    ctx.arc(px, py, 10, 0, Math.PI * 2);
                    ctx.fill();
                    if (c.t >= 1) comets.splice(i, 1);
                }

                // Expanding crimson Attack Theater shockwave rings
                for (let i = shockwaves.length - 1; i >= 0; i--) {
                    const sw = shockwaves[i];
                    sw.r += 1.45;
                    sw.life -= 0.028;
                    if (sw.life <= 0 || sw.r >= sw.maxR) { shockwaves.splice(i, 1); continue; }
                    ctx.strokeStyle = `rgba(239, 68, 68, ${(sw.life * 0.85).toFixed(2)})`;
                    ctx.lineWidth = 2.0 * sw.life;
                    ctx.beginPath();
                    ctx.arc(sw.x, sw.y, sw.r, 0, Math.PI * 2);
                    ctx.stroke();
                }

                // Trailing sparkle embers
                for (let i = embers.length - 1; i >= 0; i--) {
                    const e = embers[i];
                    e.x += e.vx;
                    e.y += e.vy;
                    e.life -= 0.035;
                    if (e.life <= 0) { embers.splice(i, 1); continue; }
                    ctx.fillStyle = e.hot
                        ? `rgba(252, 165, 165, ${e.life.toFixed(2)})`
                        : `rgba(224, 242, 254, ${e.life.toFixed(2)})`;
                    ctx.beginPath();
                    ctx.arc(e.x, e.y, 1.1 * e.life, 0, Math.PI * 2);
                    ctx.fill();
                }

                // Deep-space background shooting stars (meteors)
                if (meteors.length < 3 && Math.random() < 0.026) {
                    spawnMeteor(w, h);
                }
                for (let i = meteors.length - 1; i >= 0; i--) {
                    const m = meteors[i];
                    m.x += m.vx;
                    m.y += m.vy;
                    m.life -= m.decay;
                    const norm = Math.hypot(m.vx, m.vy) || 1;
                    const tx = m.x - (m.vx / norm) * m.len * m.life;
                    const ty = m.y - (m.vy / norm) * m.len * m.life;
                    const grad = ctx.createLinearGradient(m.x, m.y, tx, ty);
                    grad.addColorStop(0, `rgba(255, 255, 255, ${Math.max(0, m.life).toFixed(2)})`);
                    grad.addColorStop(0.35, m.hot
                        ? `rgba(248, 113, 113, ${(Math.max(0, m.life) * 0.7).toFixed(2)})`
                        : `rgba(199, 210, 254, ${(Math.max(0, m.life) * 0.6).toFixed(2)})`);
                    grad.addColorStop(1, 'rgba(0, 0, 0, 0)');
                    ctx.strokeStyle = grad;
                    ctx.lineWidth = 1.5;
                    ctx.beginPath();
                    ctx.moveTo(m.x, m.y);
                    ctx.lineTo(tx, ty);
                    ctx.stroke();
                    ctx.fillStyle = `rgba(255, 255, 255, ${Math.max(0, m.life).toFixed(2)})`;
                    ctx.beginPath();
                    ctx.arc(m.x, m.y, 1.6, 0, Math.PI * 2);
                    ctx.fill();
                    if (m.life <= 0) meteors.splice(i, 1);
                }

                // Tactical star-nodes with pulsing dual shockwaves & hover lock reticle
                for (let i = 0; i < hostPts.length; i++) {
                    const p = hostPts[i];
                    if (p.flagged) {
                        const pulse = 5.5 + ((t * 18 + i * 2.5) % 10);
                        const pAlpha = Math.max(0, 0.65 - (pulse - 5.5) * 0.06);
                        ctx.strokeStyle = `rgba(239, 68, 68, ${pAlpha.toFixed(2)})`;
                        ctx.lineWidth = 1;
                        ctx.beginPath();
                        ctx.arc(p.x, p.y, pulse, 0, Math.PI * 2);
                        ctx.stroke();
                    }
                    const ng = ctx.createRadialGradient(p.x, p.y, 0.5, p.x, p.y, p.flagged ? 10 : 7);
                    ng.addColorStop(0, '#ffffff');
                    ng.addColorStop(0.42, p.flagged ? 'rgba(239, 68, 68, 0.9)' : 'rgba(224, 242, 254, 0.72)');
                    ng.addColorStop(1, 'rgba(0,0,0,0)');
                    ctx.fillStyle = ng;
                    ctx.beginPath();
                    ctx.arc(p.x, p.y, p.flagged ? 10 : 7, 0, Math.PI * 2);
                    ctx.fill();

                    // Crisp diamond core on host node
                    ctx.fillStyle = '#ffffff';
                    ctx.beginPath();
                    ctx.moveTo(p.x, p.y - 2.6);
                    ctx.lineTo(p.x + 2.6, p.y);
                    ctx.lineTo(p.x, p.y + 2.6);
                    ctx.lineTo(p.x - 2.6, p.y);
                    ctx.closePath();
                    ctx.fill();

                    if (hoveredNode === p) {
                        ctx.save();
                        ctx.translate(p.x, p.y);
                        ctx.rotate(t * 3.5);
                        ctx.strokeStyle = '#ffffff';
                        ctx.lineWidth = 1.4;
                        ctx.setLineDash([5, 4]);
                        ctx.beginPath();
                        ctx.arc(0, 0, 14, 0, Math.PI * 2);
                        ctx.stroke();
                        ctx.setLineDash([]);
                        ctx.restore();
                    }
                }

                ctx.restore();

                // Floating live callout badges with thin leader lines
                const labels = orbState.labels.length ? orbState.labels : [
                    { text: 'wire · standby', hot: false },
                    { text: 'tls · inspector', hot: false }
                ];
                ctx.font = '600 9px ui-monospace, Menlo, Consolas, monospace';
                labels.slice(0, 3).forEach((lb, idx) => {
                    const anchor = hostPts[idx % hostPts.length] || { x: cx, y: cy };
                    const ang = idx * 2.25 - 0.85;
                    const dist = idx === 0 ? R * 0.36 : R * 0.86;
                    const lx = cx + Math.cos(ang) * dist;
                    const ly = cy + Math.sin(ang) * dist * 0.8;
                    const txt = String(lb.text || '').slice(0, 28);
                    const tw = ctx.measureText(txt).width + 11;
                    const bx = Math.max(10, Math.min(w - tw - 10, lx - tw / 2));
                    const by = Math.max(12, Math.min(h - 30, ly - 8));

                    ctx.strokeStyle = lb.hot ? 'rgba(239, 68, 68, 0.45)' : 'rgba(255, 255, 255, 0.18)';
                    ctx.lineWidth = 0.75;
                    ctx.beginPath();
                    ctx.moveTo(anchor.x, anchor.y);
                    ctx.lineTo(bx + tw / 2, by + 8);
                    ctx.stroke();

                    ctx.fillStyle = lb.hot ? 'rgba(220, 38, 38, 0.92)' : 'rgba(10, 11, 16, 0.88)';
                    ctx.strokeStyle = lb.hot ? '#fca5a5' : 'rgba(255, 255, 255, 0.22)';
                    ctx.lineWidth = 1;
                    ctx.fillRect(bx, by, tw, 16);
                    ctx.strokeRect(bx, by, tw, 16);
                    ctx.fillStyle = '#ffffff';
                    ctx.fillText(txt, bx + 5.5, by + 11);
                });

                requestAnimationFrame(draw);
            }
            requestAnimationFrame(draw);
        })();

        function renderTrafficChart() {
            const svg = document.getElementById('trafficChart');
            if (!svg) return;
            const W = 700, H = 180, padL = 38, padR = 14, padT = 14, padB = 20;
            const plotW = W - padL - padR, plotH = H - padT - padB;
            const maxVal = Math.max(10, ...ppsSeries, ...kbpsSeries);

            let grid = '';
            for (let i = 0; i <= 4; i++) {
                const y = padT + (plotH * i) / 4;
                const val = Math.round(maxVal * (1 - i / 4));
                grid += `<line x1="${padL}" y1="${y}" x2="${W - padR}" y2="${y}" stroke="rgba(255,255,255,0.06)" stroke-dasharray="2 4"/>`;
                grid += `<text x="${padL - 7}" y="${y + 3}" text-anchor="end" fill="#525666" font-size="9.5" font-family="monospace">${val}</text>`;
            }

            function buildPath(series) {
                if (!series.length) return { line: '', area: '', last: null };
                const pts = series.map((v, i) => {
                    const x = padL + (i / Math.max(series.length - 1, 1)) * plotW;
                    const y = padT + plotH - (Math.min(v, maxVal) / maxVal) * plotH;
                    return [x.toFixed(1), y.toFixed(1)];
                });
                const line = 'M ' + pts.map(p => p.join(' ')).join(' L ');
                const area = `${line} L ${pts[pts.length - 1][0]} ${(padT + plotH).toFixed(1)} L ${pts[0][0]} ${(padT + plotH).toFixed(1)} Z`;
                return { line, area, last: pts[pts.length - 1] };
            }

            const p1 = buildPath(ppsSeries);
            const p2 = buildPath(kbpsSeries);

            svg.innerHTML = `
                <defs>
                    <linearGradient id="gCrimson" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="0%" stop-color="#ef4444" stop-opacity="0.34"/>
                        <stop offset="100%" stop-color="#ef4444" stop-opacity="0.0"/>
                    </linearGradient>
                    <linearGradient id="gSilver" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="0%" stop-color="#e5e7eb" stop-opacity="0.14"/>
                        <stop offset="100%" stop-color="#e5e7eb" stop-opacity="0.0"/>
                    </linearGradient>
                </defs>
                ${grid}
                ${p2.area ? `<path d="${p2.area}" fill="url(#gSilver)"/>` : ''}
                ${p1.area ? `<path d="${p1.area}" fill="url(#gCrimson)"/>` : ''}
                ${p2.line ? `<path d="${p2.line}" fill="none" stroke="rgba(229,231,235,0.45)" stroke-width="1.3" stroke-linejoin="round"/>` : ''}
                ${p1.line ? `<path d="${p1.line}" fill="none" stroke="#ef4444" stroke-width="2" stroke-linejoin="round"/>` : ''}
                ${p1.last ? `<circle cx="${p1.last[0]}" cy="${p1.last[1]}" r="5" fill="rgba(239,68,68,0.35)"/><circle cx="${p1.last[0]}" cy="${p1.last[1]}" r="2.8" fill="#ffffff" stroke="#ef4444" stroke-width="1.4"/>` : ''}
            `;
        }

        function renderLiveLog(acts, alerts) {
            const el = document.getElementById('overviewActivity');
            if (!el) return;
            const filteredAlerts = [...(alerts || [])].reverse().filter(a => severityFilter === 'all' || String(a.severity || '').toLowerCase() === severityFilter);
            const rows = [];
            filteredAlerts.slice(0, 8).forEach(a => {
                const ts = a.timestamp ? new Date(a.timestamp).toISOString().slice(11, 19) : '--:--:--';
                const sev = String(a.severity || 'medium').toLowerCase();
                const cls = (sev === 'critical' || sev === 'high') ? 'is-alert' : 'is-warn';
                rows.push(`<div class="log-line ${cls}" onclick="showView('detections')" style="cursor:pointer;">
                    <span class="log-ts">${ts}</span>
                    <span class="log-tag">${a.rule_id || 'ALERT'}</span>
                    <span class="log-msg"><b>${a.title || a.type || 'Alert'}</b> · ${a.message || ''}</span>
                </div>`);
            });
            if (severityFilter === 'all') {
                (acts || []).slice(0, 12).forEach(act => {
                    const ts = act.timestamp ? new Date(act.timestamp).toISOString().slice(11, 19) : '--:--:--';
                    rows.push(`<div class="log-line">
                        <span class="log-ts">${ts}</span>
                        <span class="log-tag">${act.protocol || 'FLOW'}</span>
                        <span class="log-msg"><b>${act.device}</b> ${act.action} <b>${act.service}</b>${act.dst_ip ? ' → ' + act.dst_ip : ''}</span>
                    </div>`);
                });
            }
            el.innerHTML = rows.length ? rows.join('') : '<div class="empty-state" style="padding:18px;">No matching events in feed.</div>';
        }

        function renderAlerts(alerts) {
            // Note: `alerts` from /api/full-stats has already been passed through deepEscape().
            // Do NOT double-escape its string fields here.
            document.getElementById('alertBadge').textContent = alerts.length;
            const navDet = document.getElementById('navDetCount');
            if (navDet) navDet.textContent = String(alerts.filter(a => (a.status || 'new') === 'new').length);
            if (lastData) {
                const acts = [...(lastData.activity_stream || [])].reverse().filter(a =>
                    matchesFilter(`${a.device} ${a.service} ${a.category} ${a.protocol} ${a.full_url} ${a.dst_ip}`)
                );
                renderLiveLog(acts, alerts);
            }
        }

        function renderActivityRows(items) {
            if (!items.length) return '<div class="empty-state">No matching network activity yet.</div>';
            return items.map(act => {
                let details = '';
                if (act.full_url) details += `<div class="activity-url">${act.full_url}</div>`;
                if (act.method) details += `<span class="chip">${act.method}</span>`;
                if (act.dst_ip) details += `<span>→ ${act.dst_ip}</span>`;
                if (act.bytes) details += `<span>${formatBytes(act.bytes)}</span>`;
                return `
                    <div class="activity-item" style="border-left-color:${getCategoryColor(act.category)}">
                        <div class="activity-row">
                            <span class="mono" style="font-size:10.5px;color:var(--text-3);">${new Date(act.timestamp).toLocaleTimeString()}</span>
                            <strong style="color:#7dd3fc;">${act.device}</strong>
                            <span style="color:var(--text-2);">${act.action}</span>
                            <strong>${act.service}</strong>
                            <span class="chip">${act.protocol || 'TCP'}</span>
                        </div>
                        ${details ? `<div class="activity-details">${details}</div>` : ''}
                    </div>
                `;
            }).join('');
        }

        function renderHygieneAndSecrets(hygiene, leaks) {
            const h = hygiene || { grade: 'A+', status: 'clear', encryption_pct: 100, total_leaks: 0, monitored_checks: [] };
            const totalLeaks = h.total_leaks || leaks.length;
            const ringColor = h.status === 'action_required' ? '#f43f5e' : h.status === 'warning' ? '#f59e0b' : '#10b981';
            const cls = h.status === 'action_required' ? 'danger' : h.status === 'warning' ? 'warn' : '';

            // Sidebar & KPI updates
            const sg = document.getElementById('sidebarGrade');
            sg.textContent = h.grade;
            sg.className = 'grade-pill ' + cls;
            document.getElementById('sidebarEncText').textContent = `${h.encryption_pct}% encrypted app traffic`;
            document.getElementById('sidebarEncBar').style.width = `${h.encryption_pct}%`;

            document.getElementById('kpiGrade').textContent = h.grade;
            document.getElementById('kpiGrade').style.color = ringColor;
            document.getElementById('kpiEncPct').textContent = `${h.encryption_pct}% TLS`;
            document.getElementById('kpiLeakSub').textContent = totalLeaks === 0
                ? '0 leaks'
                : `${totalLeaks} leak${totalLeaks === 1 ? '' : 's'}`;

            const navBadge = document.getElementById('navSecretBadge');
            navBadge.textContent = totalLeaks === 0 ? 'Clear' : String(totalLeaks);
            navBadge.className = 'nav-badge ' + (totalLeaks === 0 ? 'ok' : 'danger');

            // Secret Audit View Hero
            const C = 2 * Math.PI * 56;
            const ring = document.getElementById('hygieneRing');
            ring.setAttribute('stroke', ringColor);
            ring.setAttribute('stroke-dashoffset', (C * (1 - h.encryption_pct / 100)).toFixed(2));
            document.getElementById('auditGrade').textContent = h.grade;
            document.getElementById('auditGrade').style.color = ringColor;
            document.getElementById('auditEncPct').textContent = `${h.encryption_pct}% TLS`;
            document.getElementById('auditHero').className = 'audit-hero' + (totalLeaks > 0 ? ' has-leaks' : '');
            document.getElementById('hygieneTitle').textContent = totalLeaks === 0
                ? 'All Clear — No Cleartext Secret Exposures Detected'
                : `${totalLeaks} Cleartext Exposure${totalLeaks === 1 ? '' : 's'} Detected`;

            const listBadge = document.getElementById('secretListBadge');
            listBadge.textContent = `${leaks.length} findings`;
            listBadge.className = 'badge ' + (leaks.length === 0 ? 'badge-emerald' : 'badge-rose');

            // Coverage matrix
            if (h.monitored_checks && h.monitored_checks.length) {
                document.getElementById('coverageGrid').innerHTML = h.monitored_checks.map(c => `
                    <div class="coverage-item">
                        <span style="color:#34d399;font-weight:700;">✓</span>
                        <span>${c}</span>
                    </div>
                `).join('');
            }

            // Findings list
            const filtered = [...leaks].reverse().filter(l =>
                matchesFilter(`${l.kind} ${l.src_ip} ${l.dst_ip} ${l.host} ${l.location} ${l.protocol}`)
            );
            document.getElementById('secretLeaksContainer').innerHTML = filtered.length ? filtered.map(l => `
                <div class="leak-card sev-${l.severity}">
                    <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:6px;">
                        <div style="display:flex;align-items:center;gap:8px;">
                            <span class="badge ${l.severity === 'high' ? 'badge-rose' : 'badge-amber'}">${l.severity.toUpperCase()}</span>
                            <strong>${l.kind}</strong>
                            <span class="chip">${l.protocol}</span>
                        </div>
                        <span class="mono" style="font-size:10.5px;color:var(--text-3);">${l.timestamp ? new Date(l.timestamp).toLocaleTimeString() : ''}</span>
                    </div>
                    <div class="mono" style="font-size:11.5px;color:var(--text-2);display:flex;gap:14px;flex-wrap:wrap;">
                        <span>Src: <strong>${l.src_ip}</strong></span>
                        <span>Dst: <strong>${l.host || l.dst_ip}${l.dst_port ? ':' + l.dst_port : ''}</strong></span>
                        <span>Where: <strong>${l.location}</strong></span>
                    </div>
                    <div class="leak-redacted">${l.redacted_detail}</div>
                    <div style="font-size:12px;color:#a7f3d0;">Remediation: ${l.remediation}</div>
                </div>
            `).join('') : '<div class="empty-state">No cleartext credentials, API keys, or tokens detected.</div>';
        }

        function updateTermClock() {
            const now = new Date().toISOString().slice(11, 19);
            const el = document.getElementById('termClock');
            if (el) el.textContent = now + ' UTC';
            const rc = document.getElementById('engineRingClock');
            if (rc) rc.textContent = now;
        }

        function updateDashboard(data) {
            lastData = data;
            const s = data.stats || {};
            const det = data.detections || {};
            const h = data.hygiene || { grade: 'A+', status: 'clear', encryption_pct: 100, total_leaks: 0 };
            const bwStr = formatBytes(s.bytes_per_second || 0) + '/s';
            const pps = Math.round(s.packets_per_second || 0);
            if (pps > peakPps) peakPps = pps;

            // Header & KPIs
            document.getElementById('totalPackets').textContent = (s.total_packets || 0).toLocaleString();
            document.getElementById('totalBytes').textContent = formatBytes(s.total_bytes || 0);
            document.getElementById('packetsPerSec').textContent = pps;
            document.getElementById('bandwidth').textContent = bwStr;
            const hdrTp = document.getElementById('hdrThroughput');
            if (hdrTp) hdrTp.textContent = bwStr;
            const dc = data.device_counts || {};
            const allDevs = data.devices || [];
            const localDevCount = typeof dc.local === 'number' ? dc.local : allDevs.filter(d => (d.scope || 'local') === 'local').length;
            const extDevCount = typeof dc.external === 'number' ? dc.external : allDevs.filter(d => d.scope === 'external').length;
            const devEl = document.getElementById('deviceCount');
            if (devEl) {
                devEl.textContent = localDevCount;
                devEl.title = `${localDevCount} Local LAN devices · ${extDevCount} External internet hosts · ${allDevs.length} total IPs seen`;
            }
            const navDev = document.getElementById('navDeviceCount');
            if (navDev) {
                navDev.textContent = localDevCount;
                navDev.title = `${localDevCount} Local LAN · ${extDevCount} External`;
            }
            document.getElementById('connectionCount').textContent = (data.top_connections || []).length;
            document.getElementById('uptime').textContent = formatTime(s.uptime_seconds || 0);
            document.getElementById('alertCount').textContent = (data.alerts || []).length;
            document.getElementById('errorCount').textContent = s.errors || 0;

            // Timeline & Engine Cards
            const tlStart = document.getElementById('tlStart');
            if (tlStart) tlStart.textContent = sessionStartStr;
            const tlPeak = document.getElementById('tlPeak');
            if (tlPeak) tlPeak.textContent = `${peakPps} pkt/s`;
            const leakCount = h.total_leaks || (data.secret_leaks || []).length;
            const docLeaks = document.getElementById('docLeaks');
            if (docLeaks) docLeaks.classList.toggle('hot', leakCount > 0);
            const docLeaksVal = document.getElementById('docLeaksVal');
            if (docLeaksVal) docLeaksVal.textContent = leakCount;
            const docRulesVal = document.getElementById('docRulesVal');
            if (docRulesVal) docRulesVal.textContent = det.rules_loaded ?? 0;
            const docBlockedVal = document.getElementById('docBlockedVal');
            if (docBlockedVal) docBlockedVal.textContent = (det.suppressed || 0) + (det.allowlisted || 0);

            // Engine Ring (13)
            const ringNum = document.getElementById('engineRingNum');
            if (ringNum) ringNum.textContent = (s.total_packets || 0).toLocaleString();
            const ringArc = document.getElementById('engineRingArc');
            if (ringArc) {
                const pct = Math.min(100, Math.max(10, ((s.total_packets || 0) % 500) / 5));
                ringArc.setAttribute('stroke-dashoffset', (351.86 * (1 - pct / 100)).toFixed(1));
            }
            const engineFoot = document.getElementById('engineFoot');
            if (engineFoot) engineFoot.textContent = `${data.paused ? 'paused' : 'live capture'} · ${det.rules_loaded ?? 0} rules`;

            // Orb state (05)
            const alertIpSet = new Set();
            const alertByIp = {};
            (data.alerts || []).forEach(a => {
                const desc = `${a.rule_id || 'ALERT'} · ${a.title || a.type || ''}`.trim();
                if (a.src) { alertIpSet.add(a.src); alertByIp[a.src] = desc; }
                if (a.dst) { alertIpSet.add(a.dst); if (!alertByIp[a.dst]) alertByIp[a.dst] = desc; }
            });
            const orbLabels = [];
            const latestAlert = (data.alerts || [])[(data.alerts || []).length - 1];
            if (latestAlert) orbLabels.push({ text: `${latestAlert.rule_id || 'ALERT'} · ${latestAlert.src || ''}`, hot: true });
            const topTalker = (data.top_talkers || [])[0];
            if (topTalker) {
                const rawNm = String(topTalker.name || topTalker.ip);
                const cleanNm = /^Unknown\s*\(/i.test(rawNm) ? topTalker.ip : rawNm;
                orbLabels.push({ text: `NODE · ${cleanNm}`, hot: false });
            }
            const topSite = (data.visited_sites || [])[0];
            if (topSite) orbLabels.push({ text: `${topSite.type || 'TLS'} · ${topSite.domain}`, hot: topSite.type === 'HTTP' });
            orbState = {
                nodes: data.devices || [],
                alertIps: alertIpSet,
                alertByIp: alertByIp,
                alerts: (data.alerts || []).length,
                pps: s.packets_per_second || 0,
                labels: orbLabels
            };
            const orbScanned = document.getElementById('orbScanned');
            if (orbScanned) orbScanned.textContent = `scanned: ${(data.devices || []).length} nodes · ${(data.top_connections || []).length} flows`;
            const orbFlagged = document.getElementById('orbFlagged');
            if (orbFlagged) orbFlagged.textContent = `flagged: ${(data.alerts || []).length}`;

            // Brief footer (09)
            const briefFoot = document.getElementById('briefFoot');
            if (briefFoot) {
                briefFoot.textContent = `${(data.alerts || []).length} alerts · ${leakCount} cleartext leaks · grade ${h.grade || 'A+'}`;
            }
            if (latestAlert && !window._aiBriefPopulated) {
                const bs = document.getElementById('briefSummary');
                const ba = document.getElementById('briefAttr');
                if (bs) bs.textContent = `${latestAlert.title || 'Security alert'}: ${latestAlert.message || ''}`;
                if (ba) ba.textContent = `— ${latestAlert.rule_id || 'NETMON'} · ${String(latestAlert.severity || 'alert').toUpperCase()}`;
            }

            renderHeaderSparks(data);
            renderTrafficChart();
            renderProtocolMatrix(data.protocols || []);
            renderHygieneMatrix(data.hygiene, data.secret_leaks || []);
            renderFlowsMatrix(data.top_connections || [], data.alerts || []);
            renderFleetNodes(data.devices || [], data.alerts || []);
            renderAttackSurface(data);
            renderPostureRings(data);
            renderHandshakeStrip(data.packets || []);
            renderAlerts(data.alerts || []);
            renderHygieneAndSecrets(data.hygiene, data.secret_leaks || []);

            // Activity
            const acts = [...(data.activity_stream || [])].reverse().filter(a =>
                matchesFilter(`${a.device} ${a.service} ${a.category} ${a.protocol} ${a.full_url} ${a.dst_ip}`)
            );
            document.getElementById('navActivityCount').textContent = acts.length;
            document.getElementById('activityCount').textContent = `${acts.length} events`;
            renderLiveLog(acts, data.alerts || []);
            document.getElementById('activityStreamContainer').innerHTML = renderActivityRows(acts);

            // Top Talkers
            const maxBytes = data.top_talkers[0]?.total_bytes || 1;
            const talkers = (data.top_talkers || []).slice(0, 10).filter(t => matchesFilter(`${t.name} ${t.ip} ${t.geo}`));
            document.getElementById('topTalkersContainer').innerHTML = talkers.length ? `<div class="bar-chart">${
                talkers.map(t => `
                    <div class="bar-row">
                        <div class="bar-label" title="${t.name}">${t.name}${t.geo ? ` <span style="color:var(--text-3);font-size:11px">· ${t.geo}</span>` : ''}</div>
                        <div class="bar-track"><div class="bar-fill" style="width:${(t.total_bytes / maxBytes) * 100}%"></div></div>
                        <div class="bar-val">${formatBytes(t.total_bytes)}</div>
                    </div>
                `).join('')
            }</div>` : '<div class="empty-state">No bandwidth data yet.</div>';

            if (typeof window.setDeviceScopeFilter !== 'function') {
                window.setDeviceScopeFilter = function(sc) {
                    window._deviceScopeFilter = sc || 'local';
                    document.querySelectorAll('.dev-scope-btn').forEach(b => b.classList.toggle('primary', b.dataset.scope === window._deviceScopeFilter));
                    if (lastData) renderDashboard(lastData);
                };
            }
            // Devices (split cleanly into Local LAN vs External internet hosts)
            if (typeof window._deviceScopeFilter !== 'string') window._deviceScopeFilter = 'local';
            const tabL = document.getElementById('devTabLocal');
            const tabE = document.getElementById('devTabExt');
            const tabA = document.getElementById('devTabAll');
            if (tabL) tabL.textContent = `Local LAN (${localDevCount})`;
            if (tabE) tabE.textContent = `External Hosts (${extDevCount})`;
            if (tabA) tabA.textContent = `All (${allDevs.length})`;
            const scopeFlt = window._deviceScopeFilter;
            const devices = allDevs.filter(d => {
                const sc = d.scope || 'local';
                if (scopeFlt === 'local' && sc !== 'local') return false;
                if (scopeFlt === 'external' && sc !== 'external') return false;
                return matchesFilter(`${d.name} ${d.ip} ${d.mac} ${d.vendor} ${sc}`);
            });
            document.getElementById('devicesContainer').innerHTML = devices.length ? devices.map(d => {
                const sc = d.scope || 'local';
                const scBadge = sc === 'local' ? '<span class="badge badge-sky">LAN</span>'
                    : sc === 'external' ? '<span class="badge badge-amber">EXT</span>'
                    : '<span class="badge">MCAST</span>';
                return `
                <div class="item-card">
                    <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;margin-bottom:5px;">
                        <strong style="color:#7dd3fc;">${escapeHtml(d.name)}</strong>
                        <div style="display:flex;gap:4px;align-items:center;">${scBadge}<span class="badge ${d.status === 'online' ? 'badge-emerald' : ''}">${escapeHtml(d.status || 'seen')}</span></div>
                    </div>
                    <div class="mono" style="font-size:12px;margin-bottom:3px;">${escapeHtml(d.ip)}</div>
                    <div style="font-size:11px;color:var(--text-2);"><span class="mono">${escapeHtml(d.mac)}</span>${d.vendor ? ` · ${escapeHtml(d.vendor)}` : ''}</div>
                    <div class="mono" style="font-size:10.5px;color:var(--text-3);margin-top:6px;">
                        ↑ ${formatBytes(d.bytes_sent)} · ↓ ${formatBytes(d.bytes_received)}
                    </div>
                </div>`;
            }).join('') : `<div class="empty-state">No ${scopeFlt === 'local' ? 'local LAN devices' : scopeFlt === 'external' ? 'external hosts' : 'hosts'} detected.</div>`;

            // Connections & Ports
            const conns = (data.top_connections || []).filter(c => matchesFilter(`${c.src} ${c.dst} ${(c.protocols || []).join(' ')}`));
            document.getElementById('connectionsContainer').innerHTML = conns.length ? `
                <table>
                    <thead><tr><th>Source</th><th>Destination</th><th>Protocols</th><th>Ports</th><th>Packets</th><th>Volume</th></tr></thead>
                    <tbody>
                        ${conns.map(c => `
                            <tr>
                                <td class="mono" style="color:#fbbf24;">${c.src}</td>
                                <td class="mono" style="color:#7dd3fc;">${c.dst}</td>
                                <td>${(c.protocols || []).map(p => `<span class="chip">${p}</span>`).join(' ')}</td>
                                <td class="mono" style="color:var(--text-2);">${(c.ports || []).slice(0, 6).join(', ')}</td>
                                <td class="mono">${c.packets.toLocaleString()}</td>
                                <td class="mono">${formatBytes(c.bytes)}</td>
                            </tr>
                        `).join('')}
                    </tbody>
                </table>
            ` : '<div class="empty-state">No active connections.</div>';

            const ports = (data.top_ports || []).slice(0, 12);
            const maxPort = ports[0]?.count || 1;
            document.getElementById('portsChart').innerHTML = ports.length ? `<div class="bar-chart">${
                ports.map(p => `
                    <div class="bar-row">
                        <div class="bar-label mono">Port ${p.port}</div>
                        <div class="bar-track"><div class="bar-fill" style="width:${(p.count / maxPort) * 100}%"></div></div>
                        <div class="bar-val">${p.count.toLocaleString()}</div>
                    </div>
                `).join('')
            }</div>` : '<div class="empty-state">No port data yet.</div>';

            // Packets (3-Pane Wireshark Workbench)
            if (!packetSearchActive) {
                wsPackets = [...(data.packets || [])].reverse().filter(p =>
                    matchesFilter(`${p.id} ${p.protocol} ${p.src_ip} ${p.dst_ip} ${p.details?.sni} ${p.details?.query}`)
                );
                renderWorkbenchList();
            }

            // Sites & DNS
            const sites = (data.visited_sites || []).filter(s => matchesFilter(`${s.domain} ${s.type}`));
            document.getElementById('visitedSitesContainer').innerHTML = sites.length ? `
                <table>
                    <thead><tr><th>Domain</th><th>Protocol</th><th>Devices</th><th>Hits</th><th>Last Seen</th></tr></thead>
                    <tbody>
                        ${sites.map(s => `
                            <tr>
                                <td class="mono" style="color:#7dd3fc;">${s.domain}</td>
                                <td><span class="badge ${s.type === 'HTTPS' ? 'badge-emerald' : 'badge-amber'}">${s.type}</span></td>
                                <td class="mono">${s.device_count}</td>
                                <td class="mono">${s.count}</td>
                                <td class="mono" style="color:var(--text-2);">${new Date(s.last_seen).toLocaleTimeString()}</td>
                            </tr>
                        `).join('')}
                    </tbody>
                </table>
            ` : '<div class="empty-state">No visited sites yet.</div>';

            const dnsEntries = Object.entries(data.dns_queries || {}).filter(([ip, qs]) =>
                matchesFilter(ip + ' ' + qs.map(q => q.domain).join(' '))
            );
            document.getElementById('dnsContainer').innerHTML = dnsEntries.length ? `<div class="device-grid">${
                dnsEntries.map(([ip, qs]) => `
                    <div class="item-card">
                        <div style="display:flex;justify-content:space-between;margin-bottom:6px;">
                            <strong class="mono" style="color:#7dd3fc;">${ip}</strong>
                            <span class="badge">${qs.length}</span>
                        </div>
                        <div class="mono" style="font-size:11px;color:var(--text-2);display:flex;flex-direction:column;gap:2px;">
                            ${qs.slice(-10).reverse().map(q => `<div>→ ${q.domain}</div>`).join('')}
                        </div>
                    </div>
                `).join('')
            }</div>` : '<div class="empty-state">No DNS queries captured.</div>';

            // HTTP
            const httpReqs = [...(data.http_requests || [])].reverse().filter(r =>
                r.info?.type === 'request' && matchesFilter(`${r.src_ip} ${r.info.host} ${r.info.path} ${r.info.method}`)
            );
            document.getElementById('httpContainer').innerHTML = httpReqs.length ? httpReqs.map(req => `
                <div class="item-card" style="margin-bottom:8px;">
                    <div class="mono" style="color:#fbbf24;font-size:12px;margin-bottom:4px;">
                        <span class="badge badge-amber" style="margin-right:6px;">${req.info.method}</span>
                        ${req.info.host}${req.info.path}
                    </div>
                    <div style="font-size:11px;color:var(--text-2);">From <span class="mono">${req.src_ip}</span> · UA: ${req.info.user_agent}</div>
                </div>
            `).join('') : '<div class="empty-state">No cleartext HTTP requests captured.</div>';
        }

        async function fetchStats() {
            try {
                const response = await apiFetch(`${API_URL}?since=${lastPacketId}&t=${Date.now()}`);
                if (!response.ok) throw new Error(`HTTP ${response.status}`);
                const data = deepEscape(await response.json());

                if (data.stats.total_packets < lastTotal) {
                    packetCache = [];
                    prevTotalPackets = null;
                }
                lastTotal = data.stats.total_packets;
                packetCache = packetCache.concat(data.packets).slice(-200);
                if (packetCache.length) lastPacketId = packetCache[packetCache.length - 1].id;
                data.packets = packetCache.slice();

                // Sample instant rate for live throughput graph
                const nowMs = Date.now();
                if (prevTotalPackets !== null && prevSampleTime !== null) {
                    const dt = Math.max((nowMs - prevSampleTime) / 1000, 0.5);
                    const dp = Math.max(0, data.stats.total_packets - prevTotalPackets);
                    const db = Math.max(0, data.stats.total_bytes - prevTotalBytes);
                    ppsSeries.push(dp / dt);
                    kbpsSeries.push((db / 1024) / dt);
                } else {
                    ppsSeries.push(data.stats.packets_per_second || 0);
                    kbpsSeries.push((data.stats.bytes_per_second || 0) / 1024);
                }
                if (ppsSeries.length > MAX_POINTS) ppsSeries.shift();
                if (kbpsSeries.length > MAX_POINTS) kbpsSeries.shift();
                prevTotalPackets = data.stats.total_packets;
                prevTotalBytes = data.stats.total_bytes;
                prevSampleTime = nowMs;

                updateDashboard(data);
                if (typeof data.paused === 'boolean' && data.paused !== paused) setPausedUI(data.paused);

                const pill = document.getElementById('captureStatusPill');
                const statusEl = document.getElementById('captureStatus');
                if (data.paused) {
                    pill.className = 'pill pill-warn';
                    statusEl.textContent = `Paused · ${data.stats.total_packets.toLocaleString()} pkts`;
                } else if (data.stats.total_packets > 0) {
                    pill.className = 'pill pill-live';
                    statusEl.textContent = `Live · ${data.stats.total_packets.toLocaleString()} pkts`;
                } else {
                    pill.className = 'pill pill-warn';
                    statusEl.textContent = 'Waiting for packets';
                }
            } catch (error) {
                document.getElementById('captureStatusPill').className = 'pill pill-danger';
                document.getElementById('captureStatus').textContent = 'Disconnected';
            }
        }

        async function fetchAIAnalysis() {
            try {
                const r = await apiFetch(AI_API_URL, { cache: 'no-store' });
                if (!r.ok) return;
                const d = await r.json();
                document.getElementById('aiSummary').textContent = d.summary || 'No summary available.';
                if (d.summary && !String(d.summary).toLowerCase().includes('not configured') && !String(d.summary).toLowerCase().includes('unavailable')) {
                    const bs = document.getElementById('briefSummary');
                    const ba = document.getElementById('briefAttr');
                    if (bs) { bs.textContent = d.summary; window._aiBriefPopulated = true; }
                    if (ba) ba.textContent = `— AI ANALYST${d.model ? ' · ' + d.model.toUpperCase() : ''}`;
                }
                document.getElementById('aiThreats').style.display = d.threats?.length ? 'block' : 'none';
                document.getElementById('aiThreatsList').innerHTML = (d.threats || []).map(t => `<div class="ai-item ai-threat">• ${escapeHtml(t)}</div>`).join('');
                document.getElementById('aiInsights').style.display = d.insights?.length ? 'block' : 'none';
                document.getElementById('aiInsightsList').innerHTML = (d.insights || []).map(i => `<div class="ai-item ai-insight">• ${escapeHtml(i)}</div>`).join('');
                if (d.last_update) document.getElementById('aiStatus').textContent = `${d.model ? d.model + ' · ' : ''}Updated ${new Date(d.last_update).toLocaleTimeString()}`;
            } catch (e) { /* ignore */ }
        }

        // ---- PCAP & History ----
        let pcapReportText = '', currentReportId = null;

        function showReport(j) {
            pcapReportText = j.report || '';
            document.getElementById('pcapReport').textContent = pcapReportText + (j.truncated ? '\n\n[... preview truncated ...]' : '');
            const dl = document.getElementById('pcapDownload'), raw = document.getElementById('pcapOpenRaw');
            dl.href = `/api/pcap/report/${j.id}`;
            raw.href = `/api/pcap/report/${j.id}?inline=1`;
            dl.style.display = raw.style.display = 'inline-flex';
            document.getElementById('pcapStatus').textContent = `${j.name} (${formatBytes(j.size)})`;
        }

        async function analyzePcap(file) {
            file = file || document.getElementById('pcapFile').files[0];
            const status = document.getElementById('pcapStatus');
            if (!file) { status.textContent = 'Choose a PCAP file first'; return; }
            const fd = new FormData();
            fd.append('file', file);
            if (document.getElementById('pcapSkipPackets').checked) fd.append('skip', 'packets');
            if (document.getElementById('pcapNoHex').checked) fd.append('no_hex', '1');
            const bpf = document.getElementById('pcapBpf').value.trim();
            const dfl = document.getElementById('pcapDfilter').value.trim();
            if (bpf) fd.append('filter', bpf);
            if (dfl) fd.append('display_filter', dfl);
            const btn = document.getElementById('pcapAnalyzeBtn');
            btn.disabled = true;
            status.textContent = `Analyzing ${file.name}...`;
            try {
                const j = await uploadWithProgress(fd);
                await followJob(j.id);
            } catch (e) {
                status.textContent = 'Error: ' + e.message;
                document.getElementById('pcapReport').textContent = 'Analysis failed: ' + e.message;
            } finally { btn.disabled = false; }
        }

        async function analyzeLive() {
            const status = document.getElementById('pcapStatus');
            status.textContent = 'Snapshotting live capture...';
            try {
                const r = await apiFetch('/api/export/report', { method: 'POST' });
                const j = await r.json();
                if (!r.ok || j.error) throw new Error(j.error || `HTTP ${r.status}`);
                await followJob(j.id);
            } catch (e) { status.textContent = 'Error: ' + e.message; }
        }

        function setProgress(pct, label) {
            const bar = document.getElementById('pcapProgress');
            bar.style.display = pct === null ? 'none' : 'block';
            if (pct !== null) { bar.firstElementChild.style.width = pct + '%'; bar.lastElementChild.textContent = label; }
        }

        function uploadWithProgress(fd) {
            return new Promise((resolve, reject) => {
                const x = new XMLHttpRequest();
                x.open('POST', '/api/pcap/analyze');
                if (csrfToken) x.setRequestHeader('X-CSRF-Token', csrfToken);
                x.upload.onprogress = e => { if (e.lengthComputable) setProgress(Math.round(100 * e.loaded / e.total), `Uploading ${Math.round(100 * e.loaded / e.total)}%`); };
                x.onload = () => {
                    let j = {};
                    try { j = JSON.parse(x.responseText); } catch (e) { j = { error: `HTTP ${x.status}` }; }
                    (x.status >= 200 && x.status < 300 && !j.error) ? resolve(j) : reject(new Error(j.error || `HTTP ${x.status}`));
                };
                x.onerror = () => reject(new Error('Upload failed'));
                x.send(fd);
            });
        }

        async function followJob(id) {
            const status = document.getElementById('pcapStatus');
            while (true) {
                const r = await apiFetch(`/api/pcap/jobs/${id}`);
                const j = await r.json();
                if (!r.ok) throw new Error(j.error || `HTTP ${r.status}`);
                if (j.status === 'error') { setProgress(null); throw new Error(j.error); }
                if (j.status === 'done') break;
                setProgress(j.progress, `${j.name}: ${j.stage} (${j.progress}%)`);
                status.textContent = 'Analyzing...';
                await new Promise(res => setTimeout(res, 700));
            }
            setProgress(null);
            await openReport(id);
            loadJobs();
        }

        async function openReport(id) {
            const r = await apiFetch(`/api/pcap/preview/${id}`);
            const j = await r.json();
            if (!r.ok) throw new Error(j.error || `HTTP ${r.status}`);
            currentReportId = id;
            document.getElementById('pcapAi').style.display = 'none';
            document.getElementById('pcapAiBtn').style.display = 'inline-flex';
            showReport(j);
        }

        async function aiReport() {
            if (!currentReportId) return;
            const box = document.getElementById('pcapAi');
            box.style.display = 'block';
            box.textContent = 'Requesting AI assessment (credentials are redacted)...';
            try {
                const r = await apiFetch(`/api/pcap/ai/${currentReportId}`, { method: 'POST' });
                const j = await r.json();
                box.textContent = j.error ? 'AI: ' + j.error : `AI assessment (${j.model}):\n\n${j.analysis}`;
            } catch (e) { box.textContent = 'AI request failed: ' + e.message; }
        }

        async function loadJobs() {
            try {
                const r = await apiFetch('/api/pcap/jobs');
                const jobs = (await r.json()).filter(j => j.status === 'done').slice(0, 10);
                document.getElementById('pcapJobs').innerHTML = jobs.length ? 'Recent reports: ' + jobs.map(j =>
                    `<a onclick="openReport('${escapeHtml(j.id)}')">${escapeHtml(j.name)} (${formatBytes(j.size)})</a>`
                ).join('') : '';
            } catch (e) { /* ignore */ }
        }

        async function loadHistory() {
            const type = document.getElementById('histType').value;
            const q = document.getElementById('histQuery').value.trim();
            const st = document.getElementById('histStatus');
            try {
                const r = await apiFetch(`/api/history?type=${encodeURIComponent(type)}&q=${encodeURIComponent(q)}&limit=500`);
                const rows = await r.json();
                if (!r.ok) throw new Error(rows.error || `HTTP ${r.status}`);
                st.textContent = `${rows.length} rows`;
                if (!rows.length) { document.getElementById('histContainer').innerHTML = '<div class="empty-state">No entries found.</div>'; return; }
                const cols = Object.keys(rows[0]);
                document.getElementById('histContainer').innerHTML = '<table><thead><tr>' +
                    cols.map(c => `<th>${escapeHtml(c)}</th>`).join('') + '</tr></thead><tbody>' +
                    rows.map(row => '<tr>' + cols.map(c => `<td class="mono">${escapeHtml(row[c] ?? '')}</td>`).join('') + '</tr>').join('') + '</tbody></table>';
            } catch (e) { st.textContent = 'Error: ' + e.message; }
        }

        let searchPos = 0, lastQuery = '';
        function searchReport() {
            const q = document.getElementById('pcapSearch').value;
            const pre = document.getElementById('pcapReport');
            if (!q || !pcapReportText) { pre.textContent = pcapReportText || pre.textContent; return; }
            const lower = pcapReportText.toLowerCase(), ql = q.toLowerCase();
            if (q !== lastQuery) { searchPos = 0; lastQuery = q; }
            let i = lower.indexOf(ql, searchPos);
            if (i < 0) i = lower.indexOf(ql);
            if (i < 0) { document.getElementById('pcapStatus').textContent = `"${q}" not found`; return; }
            searchPos = i + ql.length;
            const total = lower.split(ql).length - 1;
            document.getElementById('pcapStatus').textContent = `"${q}": ${total} matches`;
            pre.innerHTML = escapeHtml(pcapReportText.slice(0, i)) + '<mark id="pcapHit">' +
                escapeHtml(pcapReportText.slice(i, i + q.length)) + '</mark>' + escapeHtml(pcapReportText.slice(i + q.length));
            pre.scrollTop = document.getElementById('pcapHit').offsetTop - pre.offsetTop - 100;
        }

        // ---- v3.2: 3-Pane Wireshark Workbench ----
        let packetSearchActive = false;
        let wsPackets = [];
        let wsSelectedId = null;
        let wsTreeCache = {};
        let wsFilterFields = [];
        let wsColorRules = {};
        let wsAcIdx = -1;
        let wsValidateTimer = null;
        let wsCurrentRawBytes = [];

        (async function initWorkbenchMeta() {
            try {
                const [rf, rc] = await Promise.all([
                    apiFetch('/api/filter/fields'),
                    apiFetch('/api/coloring-rules'),
                ]);
                if (rf.ok) { const d = await rf.json(); wsFilterFields = d.fields || []; }
                if (rc.ok) {
                    const d = await rc.json();
                    (d.rules || []).forEach(r => { wsColorRules[r.id] = r; });
                }
            } catch (_) {}
        })();

        function wsPacketInfoText(pkt) {
            const d = pkt.details || {};
            const h = pkt.http_info || {};
            const parts = [];
            if (d.sport !== undefined && d.dport !== undefined) parts.push(`${d.sport} → ${d.dport}`);
            if (d.flags) parts.push(`[${d.flags}]`);
            if (h.type === 'request') parts.push(`${h.method || ''} ${h.host || ''}${h.path || ''}`);
            else if (h.type === 'response') parts.push(`HTTP ${h.status || ''} ${h.content_type || ''}`);
            if (d.query) parts.push(`DNS ${d.qtype || ''} ${d.query}${d.rcode ? ' rcode=' + d.rcode : ''}`);
            if (d.sni) parts.push(`SNI=${d.sni}`);
            if (d.ja4) parts.push(`JA4=${d.ja4}`);
            if (d.operation) parts.push(`ARP op=${d.operation}`);
            if (pkt.frame_redacted) parts.push('[CREDENTIAL REDACTED]');
            return parts.join(' ') || pkt.content_type || '';
        }

        const WS_ROW_H = 26;
        let wsVirtualBound = false;

        function wsRenderRowHtml(pkt, useColors) {
            const cr = useColors && pkt.color_rule ? wsColorRules[pkt.color_rule] : null;
            const style = cr ? `background:${cr.bg};color:${cr.fg};border-left-color:${cr.border};height:${WS_ROW_H}px;` : `height:${WS_ROW_H}px;`;
            const sel = pkt.id === wsSelectedId ? ' ws-selected' : '';
            const pc = getProtoColor(pkt.protocol);
            return `<tr class="${sel}" data-pid="${pkt.id}" style="${style}" onclick="wsSelectPacket(${pkt.id});openPacketDrawer(${pkt.id})" oncontextmenu="wsShowPacketCtx(event, ${pkt.id})">
                <td style="width:58px;color:#fca5a5;font-weight:700;">#${escapeHtml(pkt.id)}</td>
                <td style="width:82px;color:var(--text-3);">${escapeHtml(pkt.timestamp || '')}</td>
                <td style="width:140px;">${escapeHtml(pkt.src_ip || 'N/A')}</td>
                <td style="width:140px;">${escapeHtml(pkt.dst_ip || 'N/A')}</td>
                <td style="width:74px;color:${pc};font-weight:700;">${escapeHtml(pkt.protocol || '')}</td>
                <td style="width:58px;text-align:right;">${escapeHtml(pkt.size ?? '')}</td>
                <td>${escapeHtml(wsPacketInfoText(pkt))}</td>
            </tr>`;
        }

        function wsRenderVirtualSlice() {
            const el = document.getElementById('packetsContainer');
            const tbody = el && el.querySelector('tbody');
            if (!el || !tbody || !wsPackets.length) return;
            const useColors = document.getElementById('wsColorToggle')?.checked !== false;
            const total = wsPackets.length;
            if (total <= 180) {
                tbody.innerHTML = wsPackets.map(p => wsRenderRowHtml(p, useColors)).join('');
                return;
            }
            const scrollTop = el.scrollTop || 0;
            const viewH = el.clientHeight || 360;
            const overscan = 12;
            const start = Math.max(0, Math.floor(scrollTop / WS_ROW_H) - overscan);
            const end = Math.min(total, Math.ceil((scrollTop + viewH) / WS_ROW_H) + overscan);
            const topPad = start * WS_ROW_H;
            const botPad = Math.max(0, (total - end) * WS_ROW_H);
            let html = topPad ? `<tr style="height:${topPad}px;pointer-events:none;"><td colspan="7"></td></tr>` : '';
            for (let i = start; i < end; i++) html += wsRenderRowHtml(wsPackets[i], useColors);
            if (botPad) html += `<tr style="height:${botPad}px;pointer-events:none;"><td colspan="7"></td></tr>`;
            tbody.innerHTML = html;
        }

        function renderWorkbenchList() {
            const el = document.getElementById('packetsContainer');
            if (!el) return;
            if (!wsPackets.length) {
                el.innerHTML = '<div class="empty-state">No packets matching filter.</div>';
                return;
            }
            if (!el.querySelector('table.ws-table')) {
                el.innerHTML = `<table class="ws-table">
                    <thead><tr>
                        <th style="width:58px;">No.</th><th style="width:82px;">Time</th>
                        <th style="width:140px;">Source</th><th style="width:140px;">Destination</th>
                        <th style="width:74px;">Proto</th><th style="width:58px;text-align:right;">Len</th>
                        <th>Info</th>
                    </tr></thead>
                    <tbody></tbody>
                </table>`;
            }
            if (!wsVirtualBound) {
                wsVirtualBound = true;
                el.addEventListener('scroll', () => { if (wsPackets.length > 180) wsRenderVirtualSlice(); }, { passive: true });
            }
            wsRenderVirtualSlice();
        }

        async function wsSelectPacket(pid) {
            wsSelectedId = pid;
            document.querySelectorAll('#packetsContainer tbody tr').forEach(tr => {
                tr.classList.toggle('ws-selected', Number(tr.dataset.pid) === pid);
            });
            document.getElementById('wsFollowBtn').disabled = false;
            document.getElementById('wsOpenPageBtn').disabled = false;
            const expBtn = document.getElementById('wsExplainBtn');
            if (expBtn) expBtn.disabled = false;
            const expBox = document.getElementById('wsExplainBox');
            if (expBox) expBox.style.display = 'none';
            document.getElementById('wsTreeTitle').textContent = `Protocol Tree · Packet #${pid}`;
            document.getElementById('wsHexTitle').textContent = `Frame Hex / ASCII · Packet #${pid}`;
            document.getElementById('wsHexRange').textContent = '';

            const cacheKey = `${wsActiveSession || 'live'}:${pid}`;
            let data = wsTreeCache[cacheKey];
            if (!data) {
                document.getElementById('wsTreePane').innerHTML = '<div class="empty-state">Dissecting packet...</div>';
                try {
                    const treeUrl = wsActiveSession
                        ? `/api/workbench/${encodeURIComponent(wsActiveSession)}/packet/${pid}/tree`
                        : `/api/packet/${pid}/tree`;
                    const r = await apiFetch(treeUrl);
                    data = await r.json();
                    if (!r.ok) throw new Error(data.error || `HTTP ${r.status}`);
                    wsTreeCache[cacheKey] = data;
                } catch (e) {
                    document.getElementById('wsTreePane').innerHTML = `<div class="empty-state">Dissection error: ${escapeHtml(e.message)}</div>`;
                    return;
                }
            }
            document.getElementById('wsTreeTitle').textContent = `Protocol Tree · #${pid} (${data.engine || 'scapy'})`;
            if (data.redacted) {
                document.getElementById('wsTreePane').innerHTML = '<div class="empty-state">Raw frame withheld — cleartext credential detected. See Secret Audit.</div>';
                document.getElementById('wsHexPane').innerHTML = '<div class="empty-state">Withheld for secret protection.</div>';
                wsCurrentRawBytes = [];
                return;
            }
            wsRenderTree(data.tree || []);
            wsRenderHex(data.raw_hex || '', -1, 0);
        }

        function wsRenderTreeNodes(nodes, depth) {
            return (nodes || []).map(n => {
                const flt = String(n.filter || '');
                const val = String(n.value || '');
                const off = Number(n.offset) || 0;
                const len = Number(n.length) || 0;
                const fltBtn = flt ? `<button class="ws-tree-flt" title="Apply as Filter" data-filter="${escapeHtml(flt)}" onclick="event.stopPropagation();wsApplyFilter(this.dataset.filter)">+ Filter</button>` : '';
                if (n.children && n.children.length && depth === 0) {
                    return `<details class="ws-tree-layer" open>
                        <summary onclick="wsHighlightBytes(${off}, ${len}, this)">
                            <span>${escapeHtml(n.label || n.name)}</span>
                            <span style="color:var(--text-3);font-weight:400;">@${off}+${len}</span>
                        </summary>
                        <div>${wsRenderTreeNodes(n.children, depth + 1)}</div>
                    </details>`;
                }
                const nested = (n.children && n.children.length) ? `<div style="padding-left:12px;">${wsRenderTreeNodes(n.children, depth + 1)}</div>` : '';
                return `<div class="ws-tree-node" data-off="${off}" data-len="${len}" data-filter="${escapeHtml(flt)}" data-val="${escapeHtml(val)}"
                             onclick="wsHighlightBytes(${off}, ${len}, this)"
                             oncontextmenu="wsShowFieldCtx(event, this.dataset.filter, this.dataset.val)">
                    <span>${escapeHtml(n.label || n.name)}</span>${fltBtn}
                </div>${nested}`;
            }).join('');
        }

        function wsRenderTree(tree) {
            const pane = document.getElementById('wsTreePane');
            pane.innerHTML = tree.length ? wsRenderTreeNodes(tree, 0) : '<div class="empty-state">No protocol layers decoded.</div>';
        }

        function wsRenderHex(rawHex, hiOff, hiLen) {
            const pane = document.getElementById('wsHexPane');
            if (!rawHex) {
                pane.innerHTML = '<div class="empty-state">No raw frame bytes available.</div>';
                wsCurrentRawBytes = [];
                return;
            }
            const bytes = [];
            for (let i = 0; i < rawHex.length; i += 2) bytes.push(parseInt(rawHex.slice(i, i + 2), 16));
            wsCurrentRawBytes = bytes;
            const hiEnd = hiOff >= 0 && hiLen > 0 ? hiOff + hiLen : -1;
            const lines = [];
            for (let off = 0; off < bytes.length; off += 16) {
                const slice = bytes.slice(off, off + 16);
                let hexHtml = '', ascHtml = '';
                for (let j = 0; j < 16; j++) {
                    if (j < slice.length) {
                        const idx = off + j;
                        const b = slice[j];
                        const cls = (idx >= hiOff && idx < hiEnd) ? 'ws-b hi' : 'ws-b';
                        hexHtml += `<span class="${cls}" title="Offset ${idx} (0x${idx.toString(16)})">${b.toString(16).padStart(2, '0')}</span>${j === 7 ? '  ' : ' '}`;
                        const ch = (b >= 32 && b <= 126) ? escapeHtml(String.fromCharCode(b)) : '.';
                        ascHtml += `<span class="${cls}">${ch}</span>`;
                    } else {
                        hexHtml += j === 7 ? '    ' : '   ';
                    }
                }
                lines.push(`<div class="ws-hex-row" data-row="${off}"><span class="ws-hex-off">${off.toString(16).padStart(4, '0')}</span><span class="ws-hex-bytes">${hexHtml}</span><span class="ws-hex-ascii">${ascHtml}</span></div>`);
            }
            pane.innerHTML = lines.join('');
            if (hiOff >= 0 && hiLen > 0) {
                document.getElementById('wsHexRange').textContent = `bytes ${hiOff}..${hiOff + hiLen - 1} (${hiLen} B)`;
                const targetRow = pane.querySelector(`[data-row="${Math.floor(hiOff / 16) * 16}"]`);
                if (targetRow) targetRow.scrollIntoView({ block: 'nearest' });
            }
        }

        function wsHighlightBytes(off, len, el) {
            document.querySelectorAll('#wsTreePane .ws-tree-node.active').forEach(n => n.classList.remove('active'));
            if (el && el.classList) el.classList.add('active');
            const cached = wsTreeCache[`${wsActiveSession || 'live'}:${wsSelectedId}`];
            if (cached && cached.raw_hex) wsRenderHex(cached.raw_hex, off, len);
        }

        function wsApplyFilter(expr) {
            const inp = document.getElementById('pktFilter');
            if (!inp) return;
            inp.value = expr;
            wsHideAc();
            wsValidateFilterNow(expr);
            searchPackets();
        }

        function wsPrepareFilter(expr) {
            const inp = document.getElementById('pktFilter');
            if (!inp) return;
            inp.value = inp.value.trim() ? `${inp.value.trim()} && ${expr}` : expr;
            inp.focus();
            wsValidateFilterNow(inp.value);
        }

        function wsHideAc() {
            const list = document.getElementById('wsAcList');
            if (list) list.style.display = 'none';
            wsAcIdx = -1;
        }

        function wsOnFilterInput() {
            const inp = document.getElementById('pktFilter');
            const val = inp.value;
            const m = val.match(/([A-Za-z0-9_.]+)$/);
            const list = document.getElementById('wsAcList');
            if (m && m[1].length >= 1 && wsFilterFields.length) {
                const token = m[1].toLowerCase();
                const matches = wsFilterFields.filter(f => f.name.includes(token)).slice(0, 12);
                if (matches.length) {
                    wsAcIdx = 0;
                    list.innerHTML = matches.map((f, i) =>
                        `<div class="ws-ac-item ${i === 0 ? 'active' : ''}" onmousedown="wsPickAc('${f.name}')">
                            <span>${escapeHtml(f.name)}</span><span class="ws-ac-desc">${escapeHtml(f.description)}</span>
                        </div>`
                    ).join('');
                    list.style.display = 'block';
                } else wsHideAc();
            } else wsHideAc();

            clearTimeout(wsValidateTimer);
            wsValidateTimer = setTimeout(() => wsValidateFilterNow(val), 220);
        }

        function wsPickAc(fieldName) {
            const inp = document.getElementById('pktFilter');
            inp.value = inp.value.replace(/([A-Za-z0-9_.]+)$/, fieldName + ' ');
            wsHideAc();
            inp.focus();
            wsValidateFilterNow(inp.value);
        }

        function wsOnFilterKeydown(e) {
            const list = document.getElementById('wsAcList');
            const open = list && list.style.display === 'block';
            if (open && (e.key === 'ArrowDown' || e.key === 'ArrowUp')) {
                e.preventDefault();
                const items = list.querySelectorAll('.ws-ac-item');
                if (!items.length) return;
                wsAcIdx = (wsAcIdx + (e.key === 'ArrowDown' ? 1 : -1) + items.length) % items.length;
                items.forEach((it, i) => it.classList.toggle('active', i === wsAcIdx));
                return;
            }
            if (open && (e.key === 'Tab' || (e.key === 'Enter' && wsAcIdx >= 0))) {
                const active = list.querySelector('.ws-ac-item.active span');
                if (active && e.key === 'Tab') { e.preventDefault(); wsPickAc(active.textContent); return; }
            }
            if (e.key === 'Escape') { wsHideAc(); return; }
            if (e.key === 'Enter') { wsHideAc(); searchPackets(); }
        }

        async function wsValidateFilterNow(expr) {
            const inp = document.getElementById('pktFilter');
            const status = document.getElementById('wsFilterStatus');
            if (!inp || !status) return;
            const trimmed = (expr || '').trim();
            if (!trimmed) {
                inp.classList.remove('ws-valid', 'ws-invalid');
                status.textContent = 'READY';
                status.className = 'badge badge-sky';
                return;
            }
            try {
                const r = await apiFetch('/api/filter/validate?expr=' + encodeURIComponent(trimmed));
                const d = await r.json();
                inp.classList.toggle('ws-valid', !!d.valid);
                inp.classList.toggle('ws-invalid', !d.valid);
                status.textContent = d.valid ? `OK · ${d.engine}` : 'SYNTAX ERR';
                status.title = d.error || 'Valid display filter';
                status.className = 'badge ' + (d.valid ? 'badge-emerald' : 'badge-rose');
            } catch (_) {}
        }

        function wsShowCtx(e, items) {
            e.preventDefault();
            const menu = document.getElementById('wsCtxMenu');
            menu.innerHTML = items.map(it => it === '-'
                ? '<div class="ws-ctx-sep"></div>'
                : `<div class="ws-ctx-item" data-idx="${items.indexOf(it)}">${escapeHtml(it.label)}</div>`
            ).join('');
            menu.querySelectorAll('.ws-ctx-item').forEach(el => {
                el.onclick = () => { menu.style.display = 'none'; items[Number(el.dataset.idx)].fn(); };
            });
            menu.style.left = Math.min(e.clientX, window.innerWidth - 230) + 'px';
            menu.style.top = Math.min(e.clientY, window.innerHeight - 200) + 'px';
            menu.style.display = 'block';
        }

        document.addEventListener('click', () => {
            const m = document.getElementById('wsCtxMenu');
            if (m) m.style.display = 'none';
            wsHideAc();
        });

        function wsShowPacketCtx(e, pid) {
            const pkt = wsPackets.find(p => p.id === pid);
            if (!pkt) return;
            wsSelectPacket(pid);
            const items = [
                { label: '✦ Analyze this packet with AI', fn: () => wsExplainSelected(pid) },
                '-'
            ];
            if (pkt.src_ip) items.push({ label: `Apply Filter: ip.src == ${pkt.src_ip}`, fn: () => wsApplyFilter(`ip.src == ${pkt.src_ip}`) });
            if (pkt.dst_ip) items.push({ label: `Apply Filter: ip.dst == ${pkt.dst_ip}`, fn: () => wsApplyFilter(`ip.dst == ${pkt.dst_ip}`) });
            if (pkt.src_ip && pkt.dst_ip) items.push({ label: 'Apply Conversation Filter', fn: () => wsApplyFilter(`ip.addr == ${pkt.src_ip} && ip.addr == ${pkt.dst_ip}`) });
            items.push('-');
            items.push({ label: 'Follow TCP/UDP Stream', fn: () => wsFollowPacket(pid) });
            items.push({ label: 'Open Full Inspection Page', fn: () => window.open(`/packet/${pid}`, '_blank') });
            wsShowCtx(e, items);
        }

        function wsShowFieldCtx(e, flt, val) {
            const items = [];
            if (flt) {
                items.push({ label: `Apply as Filter: ${flt}`, fn: () => wsApplyFilter(flt) });
                items.push({ label: `Prepare (AND) Filter: ${flt}`, fn: () => wsPrepareFilter(flt) });
            }
            if (val) items.push({ label: 'Copy Value', fn: () => navigator.clipboard && navigator.clipboard.writeText(val) });
            if (items.length) wsShowCtx(e, items);
        }

        async function wsFollowPacket(pid) {
            const drawer = document.getElementById('wsStreamDrawer');
            const body = document.getElementById('wsStreamBody');
            const title = document.getElementById('wsStreamTitle');
            drawer.style.display = 'block';
            title.textContent = `Follow Stream · Packet #${pid}`;
            body.innerHTML = '<div class="empty-state">Reassembling stream...</div>';
            try {
                const streamUrl = wsActiveSession
                    ? `/api/stream?packet_id=${pid}&session_id=${encodeURIComponent(wsActiveSession)}`
                    : `/api/stream?packet_id=${pid}`;
                const r = await apiFetch(streamUrl);
                const d = await r.json();
                if (!r.ok) throw new Error(d.error || `HTTP ${r.status}`);
                title.textContent = `Follow ${d.proto.toUpperCase()} Stream · ${d.client}:${d.cport} ↔ ${d.server}:${d.sport} (${d.packets} pkts)`;
                const c2s = d.directions?.c2s || {};
                const s2c = d.directions?.s2c || {};
                body.innerHTML = `
                    <div class="ws-stream-col"><h5>Client → Server (${c2s.bytes || 0} B)</h5><pre>${escapeHtml(c2s.text || '(no data)')}</pre></div>
                    <div class="ws-stream-col"><h5>Server → Client (${s2c.bytes || 0} B)</h5><pre>${escapeHtml(s2c.text || '(no data)')}</pre></div>`;
                drawer.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
            } catch (e) {
                body.innerHTML = `<div class="empty-state">${escapeHtml(e.message)}</div>`;
            }
        }

        function wsFollowSelected() { if (wsSelectedId != null) wsFollowPacket(wsSelectedId); }
        function wsOpenSelectedPage() {
            if (wsSelectedId == null) return;
            if (wsActiveSession) { wsFollowPacket(wsSelectedId); return; }
            window.open(`/packet/${wsSelectedId}`, '_blank');
        }

        // Keyboard navigation inside the Packets workbench (j/k/arrows, /, f, Esc)
        document.addEventListener('keydown', e => {
            const view = document.getElementById('view-packets');
            if (!view || !view.classList.contains('active')) return;
            const tag = (e.target && e.target.tagName) || '';
            if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return;
            if (e.key === '/') { e.preventDefault(); document.getElementById('pktFilter')?.focus(); return; }
            if (e.key === 'f' && wsSelectedId != null) { e.preventDefault(); wsFollowSelected(); return; }
            if ((e.key === 'j' || e.key === 'ArrowDown') && wsPackets.length) {
                e.preventDefault();
                const idx = wsPackets.findIndex(p => p.id === wsSelectedId);
                const next = wsPackets[Math.min(wsPackets.length - 1, idx + 1)];
                if (next) wsSelectPacket(next.id);
            } else if ((e.key === 'k' || e.key === 'ArrowUp') && wsPackets.length) {
                e.preventDefault();
                const idx = wsPackets.findIndex(p => p.id === wsSelectedId);
                const prev = wsPackets[Math.max(0, idx <= 0 ? 0 : idx - 1)];
                if (prev) wsSelectPacket(prev.id);
            }
        });

        async function searchPackets() {
            const params = new URLSearchParams();
            const q = document.getElementById('pktQ').value.trim();
            const proto = document.getElementById('pktProto').value;
            const src = document.getElementById('pktSrc').value.trim();
            const dst = document.getElementById('pktDst').value.trim();
            const port = document.getElementById('pktPort').value.trim();
            const filterExpr = (document.getElementById('pktFilter')?.value || '').trim();
            if (q) params.set('q', q);
            if (proto) params.set('protocol', proto);
            if (src) params.set('src', src);
            if (dst) params.set('dst', dst);
            if (port) params.set('port', port);
            if (filterExpr) params.set('filter', filterExpr);
            if (wsTimeFrom != null) params.set('ts_from', String(wsTimeFrom));
            if (wsTimeTo != null) params.set('ts_to', String(wsTimeTo));
            params.set('limit', '500');
            const badge = document.getElementById('pktSearchBadge');
            try {
                const searchUrl = wsActiveSession
                    ? `/api/workbench/${encodeURIComponent(wsActiveSession)}/packets?` + params.toString()
                    : '/api/packets/search?' + params.toString();
                const r = await apiFetch(searchUrl);
                const d = await r.json();
                if (!r.ok) throw new Error(d.error || `HTTP ${r.status}`);
                packetSearchActive = true;
                badge.textContent = `${d.total} match${d.total === 1 ? '' : 'es'} / ${d.buffer_size} buffered${d.filter_engine && d.filter_engine !== 'none' ? ' · ' + d.filter_engine : ''}`;
                wsPackets = d.packets || [];
                renderWorkbenchList();
            } catch (e) {
                badge.textContent = 'Search error: ' + e.message;
            }
        }

        let wsTimeFrom = null;
        let wsTimeTo = null;
        let wsTimelineBuckets = [];

        async function wsLoadTimeline() {
            const bars = document.getElementById('wsTimelineBars');
            if (!bars) return;
            try {
                const url = wsActiveSession
                    ? `/api/timeline?buckets=48&session_id=${encodeURIComponent(wsActiveSession)}`
                    : '/api/timeline?buckets=48';
                const r = await apiFetch(url);
                if (!r.ok) return;
                const d = await r.json();
                wsTimelineBuckets = d.buckets || [];
                if (!wsTimelineBuckets.length) {
                    bars.innerHTML = '<span style="font-size:10px;color:var(--text-3);">No timestamped packets yet</span>';
                    return;
                }
                const maxP = Math.max(1, ...wsTimelineBuckets.map(b => b.packets || 0));
                bars.innerHTML = wsTimelineBuckets.map((b, i) => {
                    const h = Math.max(2, Math.round(((b.packets || 0) / maxP) * 24));
                    const active = wsTimeFrom != null && wsTimeTo != null && b.start >= wsTimeFrom - 0.001 && b.end <= wsTimeTo + 0.001;
                    const bg = active ? '#ffb000' : (b.redacted > 0 ? '#ff3355' : (b.errors > 0 ? '#f97316' : '#00d4ff'));
                    return `<div data-idx="${i}" onclick="wsSelectTimeBucket(${i})" title="${b.packets} pkts · ${b.errors} errs" style="flex:1;height:${h}px;background:${bg};opacity:${b.packets ? 0.9 : 0.2};border-radius:1px;"></div>`;
                }).join('');
            } catch (_) {}
        }

        function wsSelectTimeBucket(idx) {
            const b = wsTimelineBuckets[idx];
            if (!b) return;
            wsTimeFrom = b.start;
            wsTimeTo = b.end;
            const lbl = document.getElementById('wsTimelineLabel');
            if (lbl) {
                const t1 = new Date(b.start * 1000).toISOString().slice(11, 19);
                const t2 = new Date(b.end * 1000).toISOString().slice(11, 19);
                lbl.textContent = `${t1}–${t2} (${b.packets} pkts)`;
            }
            wsLoadTimeline();
            searchPackets();
        }

        function wsResetTimeWindow() {
            wsTimeFrom = null;
            wsTimeTo = null;
            const lbl = document.getElementById('wsTimelineLabel');
            if (lbl) lbl.textContent = 'Full window';
            wsLoadTimeline();
            if (wsActiveSession || packetSearchActive) searchPackets();
        }

        function clearPacketSearch() {
            wsTimeFrom = null;
            wsTimeTo = null;
            const lbl = document.getElementById('wsTimelineLabel');
            if (lbl) lbl.textContent = 'Full window';
            ['pktQ', 'pktSrc', 'pktDst', 'pktPort', 'pktFilter'].forEach(id => { document.getElementById(id).value = ''; });
            document.getElementById('pktProto').value = '';
            wsValidateFilterNow('');
            wsLoadTimeline();
            if (wsActiveSession) {
                searchPackets();
                return;
            }
            packetSearchActive = false;
            document.getElementById('pktSearchBadge').textContent = 'Live buffer';
            if (lastData) updateDashboard(lastData);
        }

        let wsActiveSession = '';

        async function wsRefreshSessions() {
            try {
                const r = await apiFetch('/api/workbench/sessions');
                if (!r.ok) return;
                const d = await r.json();
                const sel = document.getElementById('wsSessionSelect');
                if (!sel) return;
                sel.innerHTML = '<option value="">Live Capture</option>' +
                    (d.sessions || []).map(s => `<option value="${escapeHtml(s.id)}" ${s.id === wsActiveSession ? 'selected' : ''}>PCAP: ${escapeHtml(s.name)} (${s.packets} pkts)</option>`).join('');
            } catch (_) {}
        }

        function wsResetInspector() {
            wsSelectedId = null;
            wsCurrentRawBytes = [];
            wsTimeFrom = null;
            wsTimeTo = null;
            const tlLbl = document.getElementById('wsTimelineLabel');
            if (tlLbl) tlLbl.textContent = 'Full window';
            ['wsFollowBtn', 'wsOpenPageBtn', 'wsExplainBtn'].forEach(id => {
                const b = document.getElementById(id);
                if (b) b.disabled = true;
            });
            const expBox = document.getElementById('wsExplainBox');
            if (expBox) expBox.style.display = 'none';
            const drawer = document.getElementById('wsStreamDrawer');
            if (drawer) drawer.style.display = 'none';
            const tt = document.getElementById('wsTreeTitle');
            if (tt) tt.textContent = 'Protocol Tree';
            const ht = document.getElementById('wsHexTitle');
            if (ht) ht.textContent = 'Frame Hex / ASCII';
            const hr = document.getElementById('wsHexRange');
            if (hr) hr.textContent = '';
            const tp = document.getElementById('wsTreePane');
            if (tp) tp.innerHTML = '<div class="empty-state">Select a packet above to inspect its protocol layers.</div>';
            const hp = document.getElementById('wsHexPane');
            if (hp) hp.innerHTML = '<div class="empty-state">Click any protocol layer or field to highlight its exact bytes.</div>';
        }

        async function wsUploadWorkbenchPcap(input) {
            const f = input?.files?.[0];
            if (!f) return;
            const fd = new FormData();
            fd.append('file', f);
            const badge = document.getElementById('pktSearchBadge');
            badge.textContent = `Opening ${f.name}...`;
            try {
                const r = await apiFetch('/api/workbench/open', { method: 'POST', body: fd });
                const d = await r.json();
                if (!r.ok) throw new Error(d.error || `HTTP ${r.status}`);
                wsActiveSession = d.session.id;
                wsTreeCache = {};
                wsResetInspector();
                await wsRefreshSessions();
                wsLoadTimeline();
                await searchPackets();
            } catch (e) {
                badge.textContent = 'PCAP error: ' + e.message;
            } finally {
                input.value = '';
            }
        }

        function wsSwitchSession(sid) {
            wsActiveSession = sid || '';
            wsTreeCache = {};
            wsResetInspector();
            wsLoadTimeline();
            if (wsActiveSession) {
                searchPackets();
            } else {
                clearPacketSearch();
            }
        }

        async function wsAiTranslateFilter() {
            const inp = document.getElementById('pktFilter');
            const prompt = (inp?.value || '').trim();
            if (!prompt) return;
            const status = document.getElementById('wsFilterStatus');
            status.textContent = 'AI...';
            try {
                const r = await apiFetch('/api/ai/filter', {
                    method: 'POST', headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ prompt }),
                });
                const d = await r.json();
                if (d.filter) {
                    inp.value = d.filter;
                    wsValidateFilterNow(d.filter);
                    searchPackets();
                } else {
                    status.textContent = 'NO MATCH';
                    status.title = d.note || 'Could not translate';
                }
            } catch (_) {
                status.textContent = 'AI ERR';
            }
        }

        async function wsExplainSelected(explicitPid) {
            const pid = explicitPid != null ? explicitPid : wsSelectedId;
            if (pid == null) return;
            const box = document.getElementById('wsExplainBox');
            box.style.display = 'block';
            box.innerHTML = `<span style="color:#00d4ff;">✦ Analyzing Packet #${escapeHtml(String(pid))} with AI…</span>`;
            box.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
            try {
                const r = await apiFetch('/api/ai/explain-packet', {
                    method: 'POST', headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ packet_id: pid, session_id: wsActiveSession }),
                });
                const d = await r.json();
                if (!r.ok) throw new Error(d.error || `HTTP ${r.status}`);
                box.innerHTML = `<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:4px;">` +
                    `<strong style="color:#00d4ff;">✦ AI Packet Analysis · #${escapeHtml(String(pid))} [${escapeHtml(d.engine)}]</strong>` +
                    `<button type="button" onclick="document.getElementById('wsExplainBox').style.display='none'" style="background:none;border:none;color:var(--text-3);cursor:pointer;font-size:13px;padding:0 4px;">×</button>` +
                    `</div><div style="white-space:pre-wrap;">${escapeHtml(d.explanation)}</div>`;
            } catch (e) {
                box.textContent = 'Explain failed: ' + e.message;
            }
        }

        function wsFilterAlert(src, dst) {
            const parts = [];
            if (src) parts.push(`ip.addr == ${src}`);
            if (dst && dst !== src) parts.push(`ip.addr == ${dst}`);
            showView('packets');
            wsActiveSession = '';
            const sel = document.getElementById('wsSessionSelect');
            if (sel) sel.value = '';
            if (parts.length) wsApplyFilter(parts.join(' && '));
        }

        // ---- INTERACTIVE FULL-VIEWPORT LIVE NETWORK TOPOLOGY ENGINE ----
        const fullTopo = {
            rawNodes: [], rawEdges: [],
            nodes: [], edges: [],
            packets: [],
            zoom: 1, panX: 0, panY: 0,
            hoveredNode: null, hoveredEdge: null,
            draggingNode: null, panning: false,
            dragStartX: 0, dragStartY: 0, dragMoved: false,
            customPos: new Map(),
            animStarted: false, t: 0
        };

        function updateTopoHud() {
            const threats = fullTopo.edges.filter(e => e.alerted).length;
            const set = (id, val) => { const el = document.getElementById(id); if (el) el.textContent = String(val); };
            set('topoHudHosts', fullTopo.nodes.length);
            set('topoHudLinks', fullTopo.edges.length);
            set('topoHudThreats', threats);
            set('topoHudZoom', `ZOOM ${Math.round(fullTopo.zoom * 100)}%`);
        }

        function topoMapZoom(factor) {
            fullTopo.zoom = Math.max(0.45, Math.min(2.8, fullTopo.zoom * factor));
            updateTopoHud();
        }

        function topoMapReset() {
            fullTopo.zoom = 1; fullTopo.panX = 0; fullTopo.panY = 0;
            fullTopo.customPos.clear();
            renderFullTopologyFilter();
            updateTopoHud();
        }

        function renderFullTopologyFilter() {
            const mode = document.getElementById('topoFilterMode')?.value || 'all';
            let nodes = fullTopo.rawNodes.slice();
            let edges = fullTopo.rawEdges.slice();
            if (mode === 'internal') {
                const keep = new Set(nodes.filter(n => n.scope === 'internal').map(n => n.id));
                nodes = nodes.filter(n => keep.has(n.id));
                edges = edges.filter(e => keep.has(e.src) && keep.has(e.dst));
            } else if (mode === 'alerted') {
                const hot = new Set(nodes.filter(n => n.alerts > 0).map(n => n.id));
                for (const e of edges) {
                    if (e.alerted || hot.has(e.src) || hot.has(e.dst)) {
                        hot.add(e.src); hot.add(e.dst);
                    }
                }
                if (hot.size) {
                    nodes = nodes.filter(n => hot.has(n.id));
                    edges = edges.filter(e => hot.has(e.src) && hot.has(e.dst));
                }
            }
            const canvas = document.getElementById('fullTopoCanvas');
            const W = (canvas && canvas.clientWidth) ? canvas.clientWidth : 960;
            const H = (canvas && canvas.clientHeight) ? canvas.clientHeight : 540;
            const cx = W * 0.5, cy = H * 0.52;
            const rx = Math.min(W * 0.39, 430), ry = Math.min(H * 0.35, 245);

            const gateway = nodes.find(n => n.scope === 'internal' && /\.1$/.test(n.id));
            const internal = nodes.filter(n => n !== gateway && n.scope === 'internal');
            const external = nodes.filter(n => n !== gateway && n.scope !== 'internal');

            const nodeMap = new Map();
            const builtNodes = [];
            const place = (n, bx, by, role) => {
                const saved = fullTopo.customPos.get(n.id);
                const r = role === 'gateway' ? 15 : Math.min(15, Math.max(8, 7 + Math.log10(Math.max(n.bytes || 10, 10)) * 1.25));
                const obj = {
                    ...n, role, r,
                    x: bx, y: by,
                    baseX: bx, baseY: by,
                    peers: 0,
                    pinned: Boolean(saved)
                };
                builtNodes.push(obj);
                nodeMap.set(n.id, obj);
            };
            if (gateway) place(gateway, cx, cy, 'gateway');
            internal.forEach((n, i) => {
                const a = (i / Math.max(1, internal.length)) * Math.PI * 2 - Math.PI * 0.5;
                place(n, cx + Math.cos(a) * rx * 0.60, cy + Math.sin(a) * ry * 0.62, 'internal');
            });
            external.forEach((n, i) => {
                const a = (i / Math.max(1, external.length)) * Math.PI * 2 - Math.PI * 0.32;
                place(n, cx + Math.cos(a) * rx, cy + Math.sin(a) * ry, 'external');
            });

            // Iterative collision relaxation keeps nodes (and their labels) breathable.
            const bounds = { minX: cx - rx - 18, maxX: cx + rx + 18, minY: cy - ry - 26, maxY: cy + ry + 26 };
            for (let pass = 0; pass < 36; pass++) {
                let moved = false;
                for (let i = 0; i < builtNodes.length; i++) {
                    for (let j = i + 1; j < builtNodes.length; j++) {
                        const a = builtNodes[i], b = builtNodes[j];
                        const minDist = a.r + b.r + 44;
                        let dx = b.x - a.x, dy = b.y - a.y;
                        let dist = Math.hypot(dx, dy);
                        if (dist >= minDist) continue;
                        if (dist < 0.01) {
                            const ang = (i + 1) * 1.7 + (j + 1) * 0.9;
                            dx = Math.cos(ang); dy = Math.sin(ang); dist = 1;
                        }
                        const push = (minDist - dist) * 0.52;
                        const ux = dx / dist, uy = dy / dist;
                        if (!a.pinned) { a.x -= ux * push; a.y -= uy * push; moved = true; }
                        if (!b.pinned) { b.x += ux * push; b.y += uy * push; moved = true; }
                    }
                }
                for (const n of builtNodes) {
                    n.x = Math.max(bounds.minX, Math.min(bounds.maxX, n.x));
                    n.y = Math.max(bounds.minY, Math.min(bounds.maxY, n.y));
                }
                if (!moved) break;
            }
            // Restore user-dragged positions after relaxation.
            for (const n of builtNodes) {
                const saved = fullTopo.customPos.get(n.id);
                if (saved) { n.x = saved.x; n.y = saved.y; }
            }

            const builtEdges = [];
            for (const e of edges) {
                const a = nodeMap.get(e.src), b = nodeMap.get(e.dst);
                if (!a || !b || a === b) continue;
                a.peers++; b.peers++;
                builtEdges.push({ ...e, a, b });
            }
            fullTopo.nodes = builtNodes;
            fullTopo.edges = builtEdges;
            fullTopo.packets = [];
            const badge = document.getElementById('topoBadge');
            if (badge) badge.textContent = `${builtNodes.length} hosts · ${builtEdges.length} links`;
            updateTopoHud();
        }

        function startFullTopoLoop() {
            if (fullTopo.animStarted) return;
            const canvas = document.getElementById('fullTopoCanvas');
            if (!canvas) return;
            fullTopo.animStarted = true;
            const ctx = canvas.getContext('2d');
            const tt = document.getElementById('fullTopoTooltip');

            const resize = () => {
                const rect = canvas.parentElement.getBoundingClientRect();
                if (!rect.width || !rect.height) return;
                const dpr = Math.min(window.devicePixelRatio || 1, 1.5);
                canvas.width = Math.floor(rect.width * dpr);
                canvas.height = Math.floor(rect.height * dpr);
                ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
            };
            window.addEventListener('resize', resize);
            resize();

            const topoStars = Array.from({ length: 105 }, (_, i) => ({
                x: ((i * 73.37) % 1000) / 1000,
                y: ((i * 197.13) % 1000) / 1000,
                r: 0.35 + ((i * 31) % 100) / 100 * 1.45,
                phase: (i * 1.7) % (Math.PI * 2),
                speed: 0.35 + ((i * 17) % 100) / 100 * 1.35,
                tint: i % 7 === 0 ? '255,120,120' : (i % 5 === 0 ? '255,210,130' : '170,220,255')
            }));
            const topoDust = Array.from({ length: 20 }, (_, i) => ({
                x: ((i * 149.7) % 1000) / 1000,
                y: ((i * 251.3) % 1000) / 1000,
                vx: (((i * 19) % 21) - 10) * 0.000018,
                vy: (((i * 23) % 19) - 9) * 0.000018,
                r: 0.8 + ((i * 13) % 7) * 0.35
            }));

            const toWorld = (sx, sy) => {
                const w = canvas.clientWidth || 960, h = canvas.clientHeight || 540;
                return {
                    x: (sx - w * 0.5 - fullTopo.panX) / fullTopo.zoom + w * 0.5,
                    y: (sy - h * 0.5 - fullTopo.panY) / fullTopo.zoom + h * 0.5
                };
            };

            const drawHex = (x, y, r) => {
                ctx.beginPath();
                for (let i = 0; i < 6; i++) {
                    const a = (Math.PI / 3) * i - Math.PI / 6;
                    const px = x + Math.cos(a) * r, py = y + Math.sin(a) * r;
                    if (i === 0) ctx.moveTo(px, py); else ctx.lineTo(px, py);
                }
                ctx.closePath();
            };

            const edgeCtrl = (e, cx, cy) => {
                const mx = (e.a.x + e.b.x) * 0.5, my = (e.a.y + e.b.y) * 0.5;
                const vx = mx - cx, vy = my - cy;
                const len = Math.hypot(vx, vy) || 1;
                return { cpx: mx + (vx / len) * 26, cpy: my + (vy / len) * 26 };
            };

            canvas.addEventListener('wheel', ev => {
                ev.preventDefault();
                topoMapZoom(ev.deltaY < 0 ? 1.12 : 0.89);
            }, { passive: false });

            canvas.addEventListener('mousedown', ev => {
                const rect = canvas.getBoundingClientRect();
                const sx = ev.clientX - rect.left, sy = ev.clientY - rect.top;
                fullTopo.dragStartX = sx; fullTopo.dragStartY = sy; fullTopo.dragMoved = false;
                if (fullTopo.hoveredNode) {
                    fullTopo.draggingNode = fullTopo.hoveredNode;
                    canvas.style.cursor = 'grabbing';
                } else {
                    fullTopo.panning = true;
                    canvas.style.cursor = 'grabbing';
                }
            });

            window.addEventListener('mouseup', () => {
                if (fullTopo.draggingNode || fullTopo.panning) {
                    fullTopo.draggingNode = null;
                    fullTopo.panning = false;
                    canvas.style.cursor = (fullTopo.hoveredNode || fullTopo.hoveredEdge) ? 'pointer' : 'grab';
                }
            });

            canvas.addEventListener('mousemove', ev => {
                const rect = canvas.getBoundingClientRect();
                const sx = ev.clientX - rect.left, sy = ev.clientY - rect.top;
                const pt = toWorld(sx, sy);

                if (fullTopo.draggingNode) {
                    fullTopo.dragMoved = true;
                    fullTopo.draggingNode.x = pt.x;
                    fullTopo.draggingNode.y = pt.y;
                    fullTopo.customPos.set(fullTopo.draggingNode.id, { x: pt.x, y: pt.y });
                    return;
                }
                if (fullTopo.panning) {
                    fullTopo.dragMoved = true;
                    fullTopo.panX += sx - fullTopo.dragStartX;
                    fullTopo.panY += sy - fullTopo.dragStartY;
                    fullTopo.dragStartX = sx; fullTopo.dragStartY = sy;
                    return;
                }

                // Hit-test nodes
                fullTopo.hoveredNode = null;
                fullTopo.hoveredEdge = null;
                let bestD = 26 / fullTopo.zoom;
                for (const n of fullTopo.nodes) {
                    const d = Math.hypot(n.x - pt.x, n.y - pt.y);
                    if (d < Math.max(n.r + 7, bestD)) { bestD = d; fullTopo.hoveredNode = n; }
                }
                if (!fullTopo.hoveredNode) {
                    const w = canvas.clientWidth || 960, h = canvas.clientHeight || 540;
                    for (const e of fullTopo.edges) {
                        const { cpx, cpy } = edgeCtrl(e, w * 0.5, h * 0.5);
                        const mx = 0.25 * e.a.x + 0.5 * cpx + 0.25 * e.b.x;
                        const my = 0.25 * e.a.y + 0.5 * cpy + 0.25 * e.b.y;
                        if (Math.hypot(mx - pt.x, my - pt.y) < 18 / fullTopo.zoom) {
                            fullTopo.hoveredEdge = e; break;
                        }
                    }
                }
                canvas.style.cursor = (fullTopo.hoveredNode || fullTopo.hoveredEdge) ? 'pointer' : 'grab';

                if (tt) {
                    if (fullTopo.hoveredNode) {
                        const n = fullTopo.hoveredNode;
                        tt.className = 'orb-tooltip' + (n.alerts > 0 ? '' : ' clean');
                        tt.innerHTML = `
                            <div class="orb-tt-head">
                                <span class="orb-tt-ip">${escapeHtml(n.id)}</span>
                                <span class="badge ${n.alerts > 0 ? 'badge-rose' : (n.scope === 'internal' ? 'badge-sky' : 'badge-amber')}">${n.alerts > 0 ? `${n.alerts} ALERTS` : escapeHtml(n.role.toUpperCase())}</span>
                            </div>
                            ${n.label && n.label !== n.id ? `<div class="orb-tt-row">Host: <b>${escapeHtml(n.label)}</b></div>` : ''}
                            <div class="orb-tt-row">Volume: <b>${formatBytes(n.bytes || 0)}</b> · Peers: <b>${n.peers}</b></div>
                            <div class="orb-tt-row" style="margin-top:4px;color:#7dd3fc;">Click to filter packets · Drag to reposition</div>`;
                        tt.style.display = 'block';
                        tt.style.left = Math.min(rect.width - 230, sx + 16) + 'px';
                        tt.style.top = Math.max(8, Math.min(rect.height - 110, sy - 20)) + 'px';
                    } else if (fullTopo.hoveredEdge) {
                        const e = fullTopo.hoveredEdge;
                        tt.className = 'orb-tooltip' + (e.alerted ? '' : ' clean');
                        tt.innerHTML = `
                            <div class="orb-tt-head">
                                <span class="orb-tt-ip">${escapeHtml(e.src)} ↔ ${escapeHtml(e.dst)}</span>
                                <span class="badge ${e.alerted ? 'badge-rose' : 'badge-sky'}">${e.alerted ? 'THREAT FLOW' : 'FLOW'}</span>
                            </div>
                            <div class="orb-tt-row">Traffic: <b>${formatBytes(e.bytes || 0)}</b>${e.packets ? ` · <b>${e.packets} pkts</b>` : ''}</div>
                            <div class="orb-tt-row" style="margin-top:4px;color:#7dd3fc;">Click edge to inspect conversation →</div>`;
                        tt.style.display = 'block';
                        tt.style.left = Math.min(rect.width - 240, sx + 16) + 'px';
                        tt.style.top = Math.max(8, Math.min(rect.height - 95, sy - 20)) + 'px';
                    } else {
                        tt.style.display = 'none';
                    }
                }
            });

            canvas.addEventListener('mouseleave', () => {
                if (tt) tt.style.display = 'none';
            });

            canvas.addEventListener('click', () => {
                if (fullTopo.dragMoved) { fullTopo.dragMoved = false; return; }
                if (fullTopo.hoveredNode) {
                    wsFilterAlert(fullTopo.hoveredNode.id, '');
                } else if (fullTopo.hoveredEdge) {
                    wsFilterAlert(fullTopo.hoveredEdge.src, fullTopo.hoveredEdge.dst);
                }
            });

            function frame() {
                const viewEl = document.getElementById('view-topology');
                if (viewEl && viewEl.classList.contains('active')) {
                    if (canvas.width < 100) resize();
                    const w = canvas.clientWidth || 960, h = canvas.clientHeight || 540;
                    const cx = w * 0.5, cy = h * 0.5;
                    fullTopo.t += 0.016;
                    const t = fullTopo.t;

                    // 1. Deep Holographic Obsidian-Crimson Backdrop
                    const bg = ctx.createRadialGradient(cx, cy, 18, cx, cy, Math.max(w, h) * 0.78);
                    bg.addColorStop(0, '#160914');
                    bg.addColorStop(0.38, '#0b0c16');
                    bg.addColorStop(0.75, '#06070d');
                    bg.addColorStop(1, '#020306');
                    ctx.fillStyle = bg;
                    ctx.fillRect(0, 0, w, h);

                    // Subtle ambient dual-tone cyber nebula
                    const neb1 = ctx.createRadialGradient(cx - w * 0.25, cy - h * 0.2, 10, cx - w * 0.25, cy - h * 0.2, w * 0.42);
                    neb1.addColorStop(0, 'rgba(56, 189, 248, 0.065)');
                    neb1.addColorStop(1, 'rgba(0,0,0,0)');
                    ctx.fillStyle = neb1;
                    ctx.fillRect(0, 0, w, h);
                    const neb2 = ctx.createRadialGradient(cx + w * 0.26, cy + h * 0.18, 10, cx + w * 0.26, cy + h * 0.18, w * 0.44);
                    neb2.addColorStop(0, 'rgba(239, 68, 68, 0.075)');
                    neb2.addColorStop(1, 'rgba(0,0,0,0)');
                    ctx.fillStyle = neb2;
                    ctx.fillRect(0, 0, w, h);

                    // Twinkling holographic starfield + drifting ion dust (screen space)
                    ctx.save();
                    ctx.globalCompositeOperation = 'lighter';
                    for (const star of topoStars) {
                        const sx = ((star.x * w + fullTopo.panX * 0.06) % w + w) % w;
                        const sy = ((star.y * h + fullTopo.panY * 0.04) % h + h) % h;
                        const tw = 0.35 + 0.65 * (0.5 + 0.5 * Math.sin(t * star.speed + star.phase));
                        ctx.fillStyle = `rgba(${star.tint}, ${(0.18 + tw * 0.48).toFixed(2)})`;
                        ctx.beginPath();
                        ctx.arc(sx, sy, star.r * (0.75 + tw * 0.45), 0, Math.PI * 2);
                        ctx.fill();
                        if (star.r > 1.35) {
                            ctx.strokeStyle = `rgba(${star.tint}, ${(tw * 0.18).toFixed(2)})`;
                            ctx.lineWidth = 0.6;
                            ctx.beginPath();
                            ctx.moveTo(sx - star.r * 4, sy); ctx.lineTo(sx + star.r * 4, sy);
                            ctx.moveTo(sx, sy - star.r * 4); ctx.lineTo(sx, sy + star.r * 4);
                            ctx.stroke();
                        }
                    }
                    for (const d of topoDust) {
                        d.x = (d.x + d.vx * 60 + 1) % 1;
                        d.y = (d.y + d.vy * 60 + 1) % 1;
                        const dx = d.x * w, dy = d.y * h;
                        ctx.fillStyle = 'rgba(120, 210, 255, 0.16)';
                        ctx.beginPath(); ctx.arc(dx, dy, d.r * 2.4, 0, Math.PI * 2); ctx.fill();
                    }
                    ctx.restore();

                    // Subtle aurora ribbons breathing behind the mesh
                    ctx.save();
                    ctx.globalCompositeOperation = 'lighter';
                    for (let band = 0; band < 3; band++) {
                        const phase = t * (0.16 + band * 0.05) + band * 1.7;
                        const yBase = h * (0.2 + band * 0.27);
                        const grad = ctx.createLinearGradient(0, yBase - 40, 0, yBase + 40);
                        grad.addColorStop(0, 'rgba(0,0,0,0)');
                        grad.addColorStop(0.5, band === 1 ? 'rgba(239,68,68,0.035)' : 'rgba(56,189,248,0.038)');
                        grad.addColorStop(1, 'rgba(0,0,0,0)');
                        ctx.fillStyle = grad;
                        ctx.beginPath();
                        ctx.moveTo(0, yBase);
                        for (let x = 0; x <= w; x += 24) {
                            ctx.lineTo(x, yBase + Math.sin(x * 0.007 + phase) * 18 + Math.sin(x * 0.019 - phase * 1.6) * 7);
                        }
                        ctx.lineTo(w, yBase + 70); ctx.lineTo(0, yBase + 70); ctx.closePath();
                        ctx.fill();
                    }
                    ctx.restore();

                    ctx.save();
                    ctx.translate(cx + fullTopo.panX, cy + fullTopo.panY);
                    ctx.scale(fullTopo.zoom, fullTopo.zoom);
                    ctx.translate(-cx, -cy);

                    // 2. Holographic Micro-Grid + Crosshair Axes
                    ctx.strokeStyle = 'rgba(56, 189, 248, 0.032)';
                    ctx.lineWidth = 1 / fullTopo.zoom;
                    const step = 40;
                    for (let gx = -w; gx < w * 2; gx += step) {
                        ctx.beginPath(); ctx.moveTo(gx, -h); ctx.lineTo(gx, h * 2); ctx.stroke();
                    }
                    for (let gy = -h; gy < h * 2; gy += step) {
                        ctx.beginPath(); ctx.moveTo(-w, gy); ctx.lineTo(w * 2, gy); ctx.stroke();
                    }
                    // Precision center crosshair axes
                    ctx.strokeStyle = 'rgba(255, 255, 255, 0.05)';
                    ctx.setLineDash([4, 8]);
                    ctx.beginPath();
                    ctx.moveTo(cx - w, cy); ctx.lineTo(cx + w, cy);
                    ctx.moveTo(cx, cy - h); ctx.lineTo(cx, cy + h);
                    ctx.stroke();
                    ctx.setLineDash([]);

                    // 3. Degree-Ticked Astrolabe Radar Rings + Rotating Scanner Sweep
                    const rx = Math.min(w * 0.37, 360), ry = Math.min(h * 0.36, 220);

                    // Rotating holographic radar sweep
                    const swAng = t * 0.48;
                    ctx.save();
                    ctx.translate(cx, cy);
                    ctx.scale(1, ry / Math.max(1, rx));
                    const swGrad = ctx.createRadialGradient(0, 0, 10, 0, 0, rx * 1.06);
                    swGrad.addColorStop(0, 'rgba(56, 189, 248, 0.14)');
                    swGrad.addColorStop(0.55, 'rgba(239, 68, 68, 0.045)');
                    swGrad.addColorStop(1, 'rgba(0, 0, 0, 0)');
                    ctx.fillStyle = swGrad;
                    ctx.beginPath();
                    ctx.moveTo(0, 0);
                    ctx.arc(0, 0, rx * 1.06, swAng - 0.62, swAng);
                    ctx.closePath();
                    ctx.fill();
                    ctx.strokeStyle = 'rgba(56, 189, 248, 0.36)';
                    ctx.lineWidth = 1.1;
                    ctx.beginPath();
                    ctx.moveTo(0, 0);
                    ctx.lineTo(Math.cos(swAng) * rx * 1.06, Math.sin(swAng) * rx * 1.06);
                    ctx.stroke();
                    ctx.restore();

                    // Inner LAN ring + rotating segmented accent arc
                    ctx.strokeStyle = 'rgba(56, 189, 248, 0.24)';
                    ctx.lineWidth = 1.1;
                    ctx.beginPath(); ctx.ellipse(cx, cy, rx * 0.54, ry * 0.56, 0, 0, Math.PI * 2); ctx.stroke();
                    ctx.strokeStyle = 'rgba(56, 189, 248, 0.55)';
                    ctx.lineWidth = 1.6;
                    ctx.beginPath(); ctx.ellipse(cx, cy, rx * 0.54, ry * 0.56, 0, t * 0.35, t * 0.35 + 0.85); ctx.stroke();
                    ctx.beginPath(); ctx.ellipse(cx, cy, rx * 0.54, ry * 0.56, 0, t * 0.35 + Math.PI, t * 0.35 + Math.PI + 0.85); ctx.stroke();

                    // Central singularity reactor rings + counter-rotating plasma arcs
                    const corePulse = 0.5 + 0.5 * Math.sin(t * 2.4);
                    ctx.save();
                    ctx.translate(cx, cy);
                    for (let ring = 0; ring < 4; ring++) {
                        const rr = 16 + ring * 11 + corePulse * 3;
                        ctx.save();
                        ctx.rotate((ring % 2 === 0 ? 1 : -1) * t * (0.4 + ring * 0.17));
                        ctx.strokeStyle = ring % 2 === 0
                            ? `rgba(56, 189, 248, ${0.28 - ring * 0.045})`
                            : `rgba(239, 68, 68, ${0.26 - ring * 0.04})`;
                        ctx.lineWidth = ring === 0 ? 1.8 : 1;
                        ctx.setLineDash(ring === 0 ? [8, 5] : [3, 7]);
                        ctx.beginPath(); ctx.arc(0, 0, rr, 0, Math.PI * 2); ctx.stroke();
                        ctx.setLineDash([]);
                        ctx.restore();
                    }
                    const coreGlow = ctx.createRadialGradient(0, 0, 0, 0, 0, 70 + corePulse * 14);
                    coreGlow.addColorStop(0, `rgba(239, 68, 68, ${0.11 + corePulse * 0.07})`);
                    coreGlow.addColorStop(0.45, 'rgba(56, 189, 248, 0.035)');
                    coreGlow.addColorStop(1, 'rgba(0,0,0,0)');
                    ctx.fillStyle = coreGlow;
                    ctx.beginPath(); ctx.arc(0, 0, 84, 0, Math.PI * 2); ctx.fill();
                    ctx.restore();

                    // Outer EXTERNAL ring + degree tick marks
                    ctx.strokeStyle = 'rgba(245, 158, 11, 0.18)';
                    ctx.lineWidth = 1;
                    ctx.setLineDash([6, 6]);
                    ctx.beginPath(); ctx.ellipse(cx, cy, rx, ry, 0, 0, Math.PI * 2); ctx.stroke();
                    ctx.setLineDash([]);
                    ctx.strokeStyle = 'rgba(255, 255, 255, 0.16)';
                    for (let deg = 0; deg < 360; deg += 15) {
                        const rad = (deg * Math.PI) / 180;
                        const major = deg % 90 === 0;
                        const k0 = major ? 0.96 : 0.985;
                        const k1 = major ? 1.035 : 1.012;
                        ctx.lineWidth = major ? 1.3 : 0.7;
                        ctx.beginPath();
                        ctx.moveTo(cx + Math.cos(rad) * rx * k0, cy + Math.sin(rad) * ry * k0);
                        ctx.lineTo(cx + Math.cos(rad) * rx * k1, cy + Math.sin(rad) * ry * k1);
                        ctx.stroke();
                    }

                    // Azimuth ticks (zone legend lives in the HUD to keep the mesh uncluttered)
                    ctx.font = '600 8.5px ui-monospace, Menlo, Consolas, monospace';
                    ctx.textAlign = 'center';
                    ctx.fillStyle = 'rgba(148, 163, 184, 0.34)';
                    ctx.fillText('090°', cx + rx + 20, cy + 3);
                    ctx.fillText('270°', cx - rx - 20, cy + 3);
                    ctx.fillText('180°', cx, cy + ry + 14);
                    ctx.textAlign = 'left';

                    const hn = fullTopo.hoveredNode;
                    const he = fullTopo.hoveredEdge;

                    // 4. Dual-Layer Glowing Energy Conduits
                    for (const e of fullTopo.edges) {
                        const { cpx, cpy } = edgeCtrl(e, cx, cy);
                        const linked = (hn && (e.a === hn || e.b === hn)) || he === e;
                        const dim = (hn || he) && !linked;
                        const alpha = dim ? 0.045 : (linked ? 0.96 : (e.alerted ? 0.42 : 0.20));
                        const lw = Math.min(3.1, (e.alerted ? 1.25 : 0.8) + Math.log10(Math.max(e.bytes || 10, 10)) * 0.22);

                        ctx.save();
                        // Soft outer conduit bloom
                        if (!dim) {
                            ctx.beginPath();
                            ctx.moveTo(e.a.x, e.a.y);
                            ctx.quadraticCurveTo(cpx, cpy, e.b.x, e.b.y);
                            ctx.strokeStyle = e.alerted
                                ? `rgba(239, 68, 68, ${(alpha * 0.26).toFixed(2)})`
                                : `rgba(56, 189, 248, ${(alpha * 0.22).toFixed(2)})`;
                            ctx.lineWidth = lw + 4;
                            ctx.stroke();
                        }
                        // Crisp inner laser core
                        ctx.beginPath();
                        ctx.moveTo(e.a.x, e.a.y);
                        ctx.quadraticCurveTo(cpx, cpy, e.b.x, e.b.y);
                        if (e.alerted) {
                            ctx.strokeStyle = `rgba(248, 113, 113, ${alpha.toFixed(2)})`;
                            ctx.lineWidth = lw;
                            ctx.setLineDash([10, 5]);
                            ctx.lineDashOffset = -t * 42;
                        } else {
                            ctx.strokeStyle = `rgba(56, 189, 248, ${alpha.toFixed(2)})`;
                            ctx.lineWidth = lw;
                        }
                        ctx.stroke();
                        ctx.restore();

                        // Live midpoint telemetry micro-tag on hovered or threat link
                        if (linked) {
                            const mx = 0.25 * e.a.x + 0.5 * cpx + 0.25 * e.b.x;
                            const my = 0.25 * e.a.y + 0.5 * cpy + 0.25 * e.b.y;
                            const tag = `${formatBytes(e.bytes || 0)}${e.alerted ? ' · THREAT' : ''}`;
                            ctx.font = '700 9px ui-monospace, Menlo, Consolas, monospace';
                            ctx.textAlign = 'center';
                            const tw = ctx.measureText(tag).width + 10;
                            ctx.fillStyle = e.alerted ? 'rgba(127, 29, 29, 0.92)' : 'rgba(7, 13, 24, 0.92)';
                            ctx.strokeStyle = e.alerted ? '#ef4444' : '#38bdf8';
                            ctx.lineWidth = 0.9;
                            ctx.fillRect(mx - tw / 2, my - 8, tw, 15);
                            ctx.strokeRect(mx - tw / 2, my - 8, tw, 15);
                            ctx.fillStyle = '#ffffff';
                            ctx.fillText(tag, mx, my + 2.5);
                            ctx.textAlign = 'left';
                        }
                    }

                    // 5. High-Speed Comet Photon Packets Streaming Along Live Conduits
                    if (fullTopo.edges.length && fullTopo.packets.length < 15 && Math.random() < 0.16) {
                        const e = fullTopo.edges[Math.floor(Math.random() * fullTopo.edges.length)];
                        fullTopo.packets.push({
                            e, u: 0,
                            speed: e.alerted ? 0.022 : (0.011 + Math.random() * 0.012),
                            trail: []
                        });
                    }
                    ctx.save();
                    ctx.globalCompositeOperation = 'lighter';
                    for (let i = fullTopo.packets.length - 1; i >= 0; i--) {
                        const p = fullTopo.packets[i];
                        p.u += p.speed;
                        if (p.u >= 1) { fullTopo.packets.splice(i, 1); continue; }
                        const { cpx, cpy } = edgeCtrl(p.e, cx, cy);
                        const inv = 1 - p.u;
                        const px = inv * inv * p.e.a.x + 2 * inv * p.u * cpx + p.u * p.u * p.e.b.x;
                        const py = inv * inv * p.e.a.y + 2 * inv * p.u * cpy + p.u * p.u * p.e.b.y;
                        p.trail.push({ x: px, y: py });
                        if (p.trail.length > 8) p.trail.shift();
                        for (let j = 1; j < p.trail.length; j++) {
                            const fr = j / p.trail.length;
                            ctx.strokeStyle = p.e.alerted
                                ? `rgba(255, 72, 72, ${(fr * 0.9).toFixed(2)})`
                                : `rgba(56, 189, 248, ${(fr * 0.85).toFixed(2)})`;
                            ctx.lineWidth = fr * (p.e.alerted ? 3.2 : 2.3);
                            ctx.beginPath();
                            ctx.moveTo(p.trail[j - 1].x, p.trail[j - 1].y);
                            ctx.lineTo(p.trail[j].x, p.trail[j].y);
                            ctx.stroke();
                        }
                        const g = ctx.createRadialGradient(px, py, 0.5, px, py, p.e.alerted ? 10 : 7);
                        g.addColorStop(0, '#ffffff');
                        g.addColorStop(0.42, p.e.alerted ? 'rgba(239,68,68,0.95)' : 'rgba(56,189,248,0.9)');
                        g.addColorStop(1, 'rgba(0,0,0,0)');
                        ctx.fillStyle = g;
                        ctx.beginPath(); ctx.arc(px, py, p.e.alerted ? 10 : 7, 0, Math.PI * 2); ctx.fill();
                    }
                    ctx.restore();

                    // 6. Holographic Multi-Ring Cyber-Nodes + Target-Lock Reticles
                    ctx.textAlign = 'center';
                    for (let i = 0; i < fullTopo.nodes.length; i++) {
                        const n = fullTopo.nodes[i];
                        const isAlert = n.alerts > 0;
                        const linked = !hn || hn === n || fullTopo.edges.some(e => (e.a === hn && e.b === n) || (e.b === hn && e.a === n));
                        ctx.globalAlpha = linked ? 1 : 0.18;

                        const col = isAlert ? '#ef4444' : (n.scope === 'internal' ? '#38bdf8' : '#f59e0b');

                        // Dual expanding threat shockwaves on alerted nodes
                        if (isAlert) {
                            for (let k = 0; k < 2; k++) {
                                const pr = n.r + 5 + ((t * 18 + i * 3 + k * 11) % 22);
                                const pa = Math.max(0, 0.75 - ((pr - n.r) / 27) * 0.75);
                                ctx.strokeStyle = `rgba(239, 68, 68, ${pa.toFixed(2)})`;
                                ctx.lineWidth = 1.5;
                                ctx.beginPath(); ctx.arc(n.x, n.y, pr, 0, Math.PI * 2); ctx.stroke();
                            }
                        }

                        // Rotating segmented holographic orbital ring around every node
                        ctx.save();
                        ctx.translate(n.x, n.y);
                        ctx.rotate((isAlert ? -1 : 1) * t * (n.role === 'gateway' ? 0.9 : 0.55) + i);
                        ctx.strokeStyle = isAlert ? 'rgba(248, 113, 113, 0.75)' : (n.scope === 'internal' ? 'rgba(56, 189, 248, 0.5)' : 'rgba(245, 158, 11, 0.5)');
                        ctx.lineWidth = 1.2;
                        ctx.setLineDash(n.role === 'gateway' ? [6, 4] : [4, 6]);
                        ctx.beginPath(); ctx.arc(0, 0, n.r + 5.5, 0, Math.PI * 2); ctx.stroke();
                        ctx.setLineDash([]);
                        ctx.restore();

                        // Orbiting micro-satellites on gateway nodes
                        if (n.role === 'gateway') {
                            for (let k = 0; k < 3; k++) {
                                const sa = t * 1.35 + k * (Math.PI * 2 / 3);
                                const sxp = n.x + Math.cos(sa) * (n.r + 12);
                                const syp = n.y + Math.sin(sa) * (n.r + 12);
                                ctx.fillStyle = k === 0 ? '#fca5a5' : '#7dd3fc';
                                ctx.beginPath(); ctx.arc(sxp, syp, 1.9, 0, Math.PI * 2); ctx.fill();
                                ctx.strokeStyle = k === 0 ? 'rgba(239,68,68,0.28)' : 'rgba(56,189,248,0.25)';
                                ctx.lineWidth = 0.7;
                                ctx.beginPath(); ctx.moveTo(n.x, n.y); ctx.lineTo(sxp, syp); ctx.stroke();
                            }
                        }

                        // Soft optical bloom
                        const ng = ctx.createRadialGradient(n.x, n.y, 1, n.x, n.y, n.r * 2.6);
                        ng.addColorStop(0, isAlert ? 'rgba(239,68,68,0.62)' : (n.scope === 'internal' ? 'rgba(56,189,248,0.44)' : 'rgba(245,158,11,0.44)'));
                        ng.addColorStop(1, 'rgba(0,0,0,0)');
                        ctx.fillStyle = ng;
                        ctx.beginPath(); ctx.arc(n.x, n.y, n.r * 2.6, 0, Math.PI * 2); ctx.fill();

                        // Core chassis shape
                        ctx.fillStyle = '#070910';
                        ctx.strokeStyle = hn === n ? '#ffffff' : col;
                        ctx.lineWidth = hn === n ? 2.6 : 2.0;
                        if (n.role === 'gateway') {
                            drawHex(n.x, n.y, n.r);
                            ctx.fill(); ctx.stroke();
                            drawHex(n.x, n.y, n.r * 0.55);
                            ctx.strokeStyle = 'rgba(255,255,255,0.45)';
                            ctx.lineWidth = 1;
                            ctx.stroke();
                        } else if (n.scope !== 'internal') {
                            ctx.beginPath();
                            ctx.moveTo(n.x, n.y - n.r); ctx.lineTo(n.x + n.r, n.y);
                            ctx.lineTo(n.x, n.y + n.r); ctx.lineTo(n.x - n.r, n.y);
                            ctx.closePath();
                            ctx.fill(); ctx.stroke();
                        } else {
                            ctx.beginPath(); ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
                            ctx.fill(); ctx.stroke();
                        }

                        // Glowing inner core
                        ctx.fillStyle = '#ffffff';
                        ctx.beginPath(); ctx.arc(n.x, n.y, 2.2, 0, Math.PI * 2); ctx.fill();
                        ctx.fillStyle = col;
                        ctx.beginPath(); ctx.arc(n.x, n.y, 4.2, 0, Math.PI * 2); ctx.globalAlpha *= 0.45; ctx.fill();
                        ctx.globalAlpha = linked ? 1 : 0.18;

                        // Hover target-lock corner reticle
                        if (hn === n) {
                            const rr = n.r + 11, bk = 5;
                            ctx.strokeStyle = '#ffffff';
                            ctx.lineWidth = 1.5;
                            ctx.beginPath();
                            ctx.moveTo(n.x - rr, n.y - rr + bk); ctx.lineTo(n.x - rr, n.y - rr); ctx.lineTo(n.x - rr + bk, n.y - rr);
                            ctx.moveTo(n.x + rr - bk, n.y - rr); ctx.lineTo(n.x + rr, n.y - rr); ctx.lineTo(n.x + rr, n.y - rr + bk);
                            ctx.moveTo(n.x - rr, n.y + rr - bk); ctx.lineTo(n.x - rr, n.y + rr); ctx.lineTo(n.x - rr + bk, n.y + rr);
                            ctx.moveTo(n.x + rr - bk, n.y + rr); ctx.lineTo(n.x + rr, n.y + rr); ctx.lineTo(n.x + rr, n.y + rr - bk);
                            ctx.stroke();
                        }

                        // Alert count badge
                        if (isAlert) {
                            ctx.fillStyle = '#ef4444';
                            ctx.strokeStyle = '#070910';
                            ctx.lineWidth = 1.5;
                            ctx.beginPath(); ctx.arc(n.x + n.r * 0.85, n.y - n.r * 0.85, 8, 0, Math.PI * 2); ctx.fill(); ctx.stroke();
                            ctx.fillStyle = '#ffffff';
                            ctx.font = '700 8.5px ui-monospace, Menlo, Consolas, monospace';
                            ctx.fillText(String(n.alerts), n.x + n.r * 0.85, n.y - n.r * 0.85 + 3);
                        }

                    }

                    // Decluttered telemetry pills: try below/above/left/right and avoid node/label collisions.
                    const labelBoxes = [];
                    const occupied = fullTopo.nodes.map(n => ({
                        x: n.x - n.r - 4, y: n.y - n.r - 4, w: (n.r + 4) * 2, h: (n.r + 4) * 2
                    }));
                    const overlaps = (a, b) => !(a.x + a.w < b.x || b.x + b.w < a.x || a.y + a.h < b.y || b.y + b.h < a.y);
                    const labelOrder = fullTopo.nodes.slice().sort((a, b) => {
                        const score = n => (hn === n ? 1000 : 0) + (n.role === 'gateway' ? 200 : 0) + (n.alerts > 0 ? 100 : 0) + (n.peers || 0);
                        return score(b) - score(a);
                    });
                    ctx.font = '600 9.5px ui-monospace, Menlo, Consolas, monospace';
                    for (const n of labelOrder) {
                        const isAlert = n.alerts > 0;
                        const col = isAlert ? '#ef4444' : (n.scope === 'internal' ? '#38bdf8' : '#f59e0b');
                        const lbl = n.role === 'gateway' ? `GW · ${n.id}` : n.id;
                        const tw = ctx.measureText(lbl).width + 14;
                        const th = 16;
                        const pad = 6;
                        const candidates = [
                            { x: n.x - tw / 2, y: n.y + n.r + 8, align: 'center', tx: n.x },
                            { x: n.x - tw / 2, y: n.y - n.r - th - 8, align: 'center', tx: n.x },
                            { x: n.x + n.r + 8, y: n.y - th / 2, align: 'left', tx: n.x + n.r + 14 },
                            { x: n.x - n.r - 8 - tw, y: n.y - th / 2, align: 'right', tx: n.x - n.r - 14 },
                        ];
                        const important = hn === n || n.role === 'gateway' || isAlert;
                        let chosen = null;
                        for (const cand of candidates) {
                            const box = { x: cand.x - pad, y: cand.y - pad, w: tw + pad * 2, h: th + pad * 2 };
                            if (!occupied.some(o => overlaps(box, o)) && !labelBoxes.some(o => overlaps(box, o))) {
                                chosen = { ...cand, box }; break;
                            }
                        }
                        if (!chosen && important) {
                            const cand = candidates[0];
                            chosen = { ...cand, box: { x: cand.x - pad, y: cand.y - pad, w: tw + pad * 2, h: th + pad * 2 } };
                        }
                        if (!chosen) continue;
                        labelBoxes.push(chosen.box);
                        const linked = !hn || hn === n || fullTopo.edges.some(e => (e.a === hn && e.b === n) || (e.b === hn && e.a === n));
                        ctx.globalAlpha = linked ? 1 : 0.24;
                        const px = chosen.x, py = chosen.y;
                        ctx.fillStyle = isAlert ? 'rgba(69, 10, 10, 0.94)' : 'rgba(6, 9, 16, 0.92)';
                        ctx.strokeStyle = hn === n ? '#ffffff' : (isAlert ? 'rgba(239, 68, 68, 0.82)' : 'rgba(56, 189, 248, 0.36)');
                        ctx.lineWidth = hn === n ? 1.4 : 0.9;
                        ctx.fillRect(px, py, tw, th);
                        ctx.strokeRect(px, py, tw, th);
                        ctx.fillStyle = col;
                        ctx.fillRect(px, py, 3, th);
                        ctx.fillStyle = isAlert ? '#fecaca' : '#f1f5f9';
                        ctx.textAlign = chosen.align;
                        ctx.fillText(lbl, chosen.tx, py + 11.5);
                        ctx.textAlign = 'center';
                    }
                    ctx.globalAlpha = 1;
                    ctx.textAlign = 'left';
                    ctx.restore();

                    // 7. Screen-space Holographic HUD Frame Brackets & Live Telemetry Overlay
                    // Expanding threat pulse rings when any threat link exists
                    const threatCount = fullTopo.edges.filter(e => e.alerted).length;
                    if (threatCount > 0) {
                        ctx.save();
                        ctx.globalCompositeOperation = 'lighter';
                        for (let k = 0; k < 3; k++) {
                            const pr = ((t * 42 + k * 130) % Math.max(w, h) * 0.72) + 40;
                            const pa = Math.max(0, 0.16 - pr / Math.max(w, h) * 0.16);
                            ctx.strokeStyle = `rgba(239, 68, 68, ${pa.toFixed(3)})`;
                            ctx.lineWidth = 1.4;
                            ctx.beginPath(); ctx.arc(cx, cy, pr, 0, Math.PI * 2); ctx.stroke();
                        }
                        ctx.restore();
                    }

                    // Horizontal holographic scan beam sweeping the canvas
                    const beamY = ((t * 46) % (h + 180)) - 90;
                    const beam = ctx.createLinearGradient(0, beamY - 70, 0, beamY + 70);
                    beam.addColorStop(0, 'rgba(0,0,0,0)');
                    beam.addColorStop(0.48, 'rgba(56, 189, 248, 0.035)');
                    beam.addColorStop(0.5, 'rgba(125, 211, 252, 0.16)');
                    beam.addColorStop(0.52, 'rgba(56, 189, 248, 0.035)');
                    beam.addColorStop(1, 'rgba(0,0,0,0)');
                    ctx.fillStyle = beam;
                    ctx.fillRect(0, beamY - 70, w, 140);

                    // Bottom signal oscilloscope trace
                    ctx.save();
                    ctx.globalCompositeOperation = 'lighter';
                    const waveW = Math.min(260, w * 0.24);
                    const waveX = w * 0.5 - waveW * 0.5;
                    const waveY = h - 28;
                    ctx.strokeStyle = threatCount > 0 ? 'rgba(248, 113, 113, 0.55)' : 'rgba(56, 189, 248, 0.5)';
                    ctx.lineWidth = 1.2;
                    ctx.beginPath();
                    for (let x = 0; x <= waveW; x += 4) {
                        const env = Math.sin((x / waveW) * Math.PI);
                        const y = waveY + Math.sin(x * 0.11 + t * 5.2) * 5 * env + Math.sin(x * 0.31 - t * 3.1) * 2.2 * env;
                        if (x === 0) ctx.moveTo(waveX + x, y); else ctx.lineTo(waveX + x, y);
                    }
                    ctx.stroke();
                    ctx.restore();

                    const pad = 12, bl = 16;
                    ctx.strokeStyle = 'rgba(239, 68, 68, 0.48)';
                    ctx.lineWidth = 1.4;
                    ctx.beginPath();
                    ctx.moveTo(pad, pad + bl); ctx.lineTo(pad, pad); ctx.lineTo(pad + bl, pad);
                    ctx.moveTo(w - pad - bl, pad); ctx.lineTo(w - pad, pad); ctx.lineTo(w - pad, pad + bl);
                    ctx.moveTo(pad, h - pad - bl); ctx.lineTo(pad, h - pad); ctx.lineTo(pad + bl, h - pad);
                    ctx.moveTo(w - pad - bl, h - pad); ctx.lineTo(w - pad, h - pad); ctx.lineTo(w - pad, h - pad - bl);
                    ctx.stroke();

                    ctx.textAlign = 'left';
                }
                requestAnimationFrame(frame);
            }
            requestAnimationFrame(frame);
        }

        async function loadTopology() {
            try {
                const r = await apiFetch('/api/topology');
                const d = await r.json();
                fullTopo.rawNodes = d.nodes || [];
                fullTopo.rawEdges = d.edges || [];
                startFullTopoLoop();
                renderFullTopologyFilter();
            } catch (_) {}
        }

        function wsJumpToPacket(pid) {
            if (wsActiveSession) {
                wsActiveSession = '';
                const sel = document.getElementById('wsSessionSelect');
                if (sel) sel.value = '';
                wsResetInspector();
                clearPacketSearch();
            }
            showView('packets');
            wsSelectPacket(pid);
        }

        // ---- Phase 2: Diagnostics (TLS Keylog, Expert Info, Export Objects, Hierarchy, IO Graph, Flow Diagram) ----
        async function loadDiagnostics() {
            await Promise.all([loadKeylogStatus(), loadExpertInfo(), loadProtocolHierarchy(), loadExportObjects(), loadIOGraph(), loadFlowDiagram(), loadProcesses(), refreshDiffSelectors(), loadEtaReport(), loadCarvedArtifacts()]);
        }

        async function loadEtaReport() {
            const el = document.getElementById('diagEtaContainer');
            const badge = document.getElementById('etaFindingsBadge');
            try {
                const r = await apiFetch('/api/eta/report');
                if (!r.ok) return;
                const d = await r.json();
                if (badge) {
                    badge.textContent = `${d.total_findings || 0} findings · ${d.encrypted_flows_analyzed || 0} enc flows`;
                    badge.className = 'badge ' + ((d.total_findings || 0) > 0 ? 'badge-rose' : 'badge-emerald');
                }
                const sections = [];
                if (d.beacons && d.beacons.length) {
                    sections.push(`<div style="margin-bottom:10px;"><strong style="color:#fca5a5;">Suspected Encrypted C2 Beacons (${d.beacons.length})</strong>` +
                        `<table><thead><tr><th>Flow</th><th>Packets</th><th>Mean Interval</th><th>Jitter CV</th><th>Score</th><th>Hint</th></tr></thead><tbody>` +
                        d.beacons.map(b => `<tr><td class="mono">${escapeHtml(b.src_ip)} → ${escapeHtml(b.dst_ip)}:${b.dst_port}</td><td class="mono">${b.packets}</td><td class="mono">${b.mean_interval_s}s</td><td class="mono">${b.jitter_cv}</td><td><span class="badge badge-rose">${b.periodicity_score}%</span></td><td>${escapeHtml(b.hint)}</td></tr>`).join('') +
                        `</tbody></table></div>`);
                }
                if (d.sni_mismatches && d.sni_mismatches.length) {
                    sections.push(`<div style="margin-bottom:10px;"><strong style="color:#fcd34d;">SNI-vs-DNS Mismatches (${d.sni_mismatches.length})</strong>` +
                        `<table><thead><tr><th>Host → Target</th><th>TLS SNI</th><th>Reason</th></tr></thead><tbody>` +
                        d.sni_mismatches.map(m => `<tr><td class="mono">${escapeHtml(m.src_ip)} → ${escapeHtml(m.dst_ip)}:${m.dst_port}</td><td class="mono" style="color:#7dd3fc;">${escapeHtml(m.sni)}</td><td>${escapeHtml(m.reason)}</td></tr>`).join('') +
                        `</tbody></table></div>`);
                }
                if (d.tunnels && d.tunnels.length) {
                    sections.push(`<div style="margin-bottom:10px;"><strong style="color:#7dd3fc;">DoH / DoT / Tor / VPN Indicators (${d.tunnels.length})</strong>` +
                        `<table><thead><tr><th>Type</th><th>Flow</th><th>SNI</th><th>Detail</th></tr></thead><tbody>` +
                        d.tunnels.map(t => `<tr><td><span class="badge ${t.severity === 'high' ? 'badge-rose' : 'badge-amber'}">${escapeHtml(t.kind)}</span></td><td class="mono">${escapeHtml(t.src_ip)} → ${escapeHtml(t.dst_ip)}:${t.dst_port}</td><td class="mono">${escapeHtml(t.sni || '—')}</td><td>${escapeHtml(t.reason)}</td></tr>`).join('') +
                        `</tbody></table></div>`);
                }
                if (d.size_anomalies && d.size_anomalies.length) {
                    sections.push(`<div><strong style="color:#cbd5e1;">Uniform Encrypted Padding Anomalies (${d.size_anomalies.length})</strong>` +
                        `<table><thead><tr><th>Flow</th><th>Packets</th><th>Mean Size</th><th>StdDev</th></tr></thead><tbody>` +
                        d.size_anomalies.map(s => `<tr><td class="mono">${escapeHtml(s.src_ip)} → ${escapeHtml(s.dst_ip)}:${s.dst_port}</td><td class="mono">${s.packets}</td><td class="mono">${s.mean_size} B</td><td class="mono">${s.size_std}</td></tr>`).join('') +
                        `</tbody></table></div>`);
                }
                el.innerHTML = sections.length ? sections.join('') : `<div class="empty-state">Analyzed ${d.encrypted_flows_analyzed || 0} encrypted flows — no beacons, SNI-vs-DNS mismatches, or covert tunnels detected.</div>`;
            } catch (e) { /* ignore */ }
        }

        async function loadCarvedArtifacts() {
            const el = document.getElementById('diagCarverContainer');
            const badge = document.getElementById('carverCountBadge');
            try {
                const r = await apiFetch('/api/carver/objects');
                if (!r.ok) return;
                const d = await r.json();
                const items = d.artifacts || [];
                if (badge) badge.textContent = `${items.length} artifacts · YARA ${d.yara_available ? 'on' : 'heuristics'}`;
                el.innerHTML = items.length ? `
                    <table><thead><tr><th>Proto</th><th>File / Type</th><th>Flow</th><th>Size</th><th>Entropy</th><th>Signatures</th><th>SHA-256</th><th>Triage</th></tr></thead>
                    <tbody>${items.map(a => `<tr>
                        <td><span class="badge ${a.risk === 'critical' || a.risk === 'high' ? 'badge-rose' : 'badge-sky'}">${escapeHtml(a.protocol)}</span></td>
                        <td><strong>${escapeHtml(a.filename)}</strong><div style="font-size:10px;color:var(--text-3);">${escapeHtml(a.file_type)}${a.note ? ' · ' + escapeHtml(a.note) : ''}</div></td>
                        <td class="mono">${escapeHtml(a.src_ip)} → ${escapeHtml(a.dst_ip)}:${a.dst_port}</td>
                        <td class="mono">${formatBytes(a.size || 0)}</td>
                        <td class="mono" style="color:${a.packed_or_encrypted ? '#fca5a5' : 'var(--text-2)'};">${a.entropy}</td>
                        <td>${(a.matches || []).length ? a.matches.map(m => `<span class="badge badge-rose">${escapeHtml(m.rule)}</span>`).join(' ') : '<span style="color:var(--text-3);">clean</span>'}</td>
                        <td class="mono" style="color:var(--text-3);" title="${escapeHtml(a.sha256)}">${escapeHtml(a.sha256.slice(0, 12))}…</td>
                        <td><button class="icon-btn" onclick="lookupCarvedHashUI('${escapeHtml(a.sha256)}')">Hash Lookup</button></td>
                    </tr>`).join('')}</tbody></table>` : '<div class="empty-state">No multi-protocol artifacts carved from the current packet buffer yet.</div>';
            } catch (e) { /* ignore */ }
        }

        async function lookupCarvedHashUI(sha256) {
            const box = document.getElementById('carverLookupResult');
            if (box) { box.style.display = 'block'; box.textContent = `Querying MalwareBazaar / VirusTotal for SHA-256 ${sha256.slice(0, 16)}… (hash-only)`; }
            try {
                const r = await apiFetch('/api/carver/lookup', {
                    method: 'POST', headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ sha256 })
                });
                const d = await r.json();
                if (!r.ok) throw new Error(d.error || `HTTP ${r.status}`);
                if (box) {
                    const mb = (d.sources || {}).malwarebazaar || {};
                    const vt = (d.sources || {}).virustotal;
                    box.innerHTML = `<span style="color:${d.malicious ? '#ef4444' : '#34d399'};">${d.malicious ? '▲ MALICIOUS MATCH' : '✓ No known malware hit'}</span> · SHA-256 ${escapeHtml(sha256.slice(0, 16))}… · MalwareBazaar: ${escapeHtml(mb.found ? (mb.signature || 'match') : (mb.status || mb.error || 'not found'))}` +
                        (vt ? ` · VirusTotal: ${escapeHtml(vt.found ? `${vt.malicious} malicious` : (vt.error || 'not found'))}` : '');
                }
            } catch (e) {
                if (box) box.textContent = 'Lookup failed: ' + e.message;
            }
        }

        async function applyCaptureProfileUI() {
            const prof = document.getElementById('captureProfileSelect')?.value || 'full';
            try {
                const r = await apiFetch('/api/capture/profile', {
                    method: 'POST', headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ profile: prof })
                });
                const d = await r.json();
                if (!r.ok) throw new Error(d.error || `HTTP ${r.status}`);
                loadAuditIntel();
                alert(`BPF Profile "${d.active}" saved.\nFilter: ${d.bpf || '(full wire)'}\n${d.note}`);
            } catch (e) { alert('Profile update failed: ' + e.message); }
        }

        async function loadProcesses() {
            const el = document.getElementById('diagProcContainer');
            const badge = document.getElementById('diagProcBadge');
            if (!el) return;
            try {
                const r = await apiFetch('/api/processes');
                const d = await r.json();
                if (badge) badge.textContent = d.available ? `${(d.processes || []).length} procs · ${d.containers || 0} containers` : 'Linux /proc unavailable';
                const procs = d.processes || [];
                if (!procs.length) {
                    el.innerHTML = `<div class="empty-state">${d.available ? 'No process-attributed packets yet (live capture only; offline PCAP replay has no host sockets).' : 'Host process attribution requires Linux /proc/net.'}</div>`;
                    return;
                }
                el.innerHTML = `<table class="data-table"><thead><tr><th>PID</th><th>Process</th><th>User</th><th>Container</th><th>Packets</th><th>Bytes</th><th>Protocols</th><th></th></tr></thead><tbody>` +
                    procs.map(p => `<tr><td>${p.pid}</td><td><strong>${escapeHtml(p.name)}</strong><div style="font-size:10px;color:var(--text-3);max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtml(p.cmdline || '')}</div></td><td>${escapeHtml(p.user || '—')}</td><td>${p.container_id ? `<span class="badge badge-sky">${escapeHtml(p.container_runtime || 'ctr')}:${escapeHtml(p.container_id)}</span>` : '—'}</td><td>${p.packets}</td><td>${formatBytes(p.bytes)}</td><td>${escapeHtml((p.protocols || []).join(', '))}</td><td><button class="ws-preset-btn" data-proc="${escapeHtml(p.name)}" onclick="showView('packets');wsApplyFilter('process.name == \"' + this.dataset.proc.replace(/\"/g,'') + '\"')">Filter</button></td></tr>`).join('') +
                    '</tbody></table>';
            } catch (_) {}
        }

        async function refreshDiffSelectors() {
            try {
                const r = await apiFetch('/api/workbench/sessions');
                if (!r.ok) return;
                const d = await r.json();
                const opts = '<option value="live">Live Capture</option>' +
                    (d.sessions || []).map(s => `<option value="${escapeHtml(s.id)}">PCAP: ${escapeHtml(s.name)} (${s.packets} pkts)</option>`).join('');
                ['diffLeftSelect', 'diffRightSelect'].forEach(id => {
                    const sel = document.getElementById(id);
                    if (!sel) return;
                    const prev = sel.value;
                    sel.innerHTML = opts;
                    if (prev) sel.value = prev;
                });
            } catch (_) {}
        }

        async function runPcapDiff() {
            const left = document.getElementById('diffLeftSelect')?.value || 'live';
            const right = document.getElementById('diffRightSelect')?.value || 'live';
            const el = document.getElementById('diagDiffContainer');
            if (!el) return;
            el.innerHTML = '<div class="empty-state">Comparing captures...</div>';
            try {
                const r = await apiFetch('/api/workbench/diff', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ left, right }),
                });
                const d = await r.json();
                if (!r.ok) throw new Error(d.error || `HTTP ${r.status}`);
                const fmtDelta = n => (n > 0 ? `<span style="color:#00e68a;">+${n}</span>` : (n < 0 ? `<span style="color:#ff3355;">${n}</span>` : '0'));
                el.innerHTML = `
                    <div style="display:grid;grid-template-columns:repeat(4,1fr);gap:8px;margin-bottom:10px;">
                        <div class="stat-card"><div class="stat-label">Packets (${escapeHtml(d.left.label)} → ${escapeHtml(d.right.label)})</div><div class="stat-value" style="font-size:15px;">${d.left.packets} → ${d.right.packets} (${fmtDelta(d.delta.packets)})</div></div>
                        <div class="stat-card"><div class="stat-label">Bytes</div><div class="stat-value" style="font-size:15px;">${formatBytes(d.left.bytes)} → ${formatBytes(d.right.bytes)}</div></div>
                        <div class="stat-card"><div class="stat-label">Unique Hosts</div><div class="stat-value" style="font-size:15px;">${d.left.unique_hosts} → ${d.right.unique_hosts} (${fmtDelta(d.delta.unique_hosts)})</div></div>
                        <div class="stat-card"><div class="stat-label">Unique Flows</div><div class="stat-value" style="font-size:15px;">${d.left.unique_flows} → ${d.right.unique_flows} (${fmtDelta(d.delta.unique_flows)})</div></div>
                    </div>
                    <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;">
                        <div><strong>New Hosts (+${(d.added_hosts || []).length})</strong><div style="font-size:11px;margin-top:4px;">${(d.added_hosts || []).slice(0, 8).map(h => `<div>+ ${escapeHtml(h.ip)} (${h.packets} pkts)</div>`).join('') || '<span style="color:var(--text-3);">None</span>'}</div></div>
                        <div><strong>Removed Hosts (-${(d.removed_hosts || []).length})</strong><div style="font-size:11px;margin-top:4px;">${(d.removed_hosts || []).slice(0, 8).map(h => `<div>- ${escapeHtml(h.ip)} (${h.packets} pkts)</div>`).join('') || '<span style="color:var(--text-3);">None</span>'}</div></div>
                        <div><strong>New Domains (+${(d.added_domains || []).length})</strong><div style="font-size:11px;margin-top:4px;">${(d.added_domains || []).slice(0, 8).map(dom => `<div>+ ${escapeHtml(dom)}</div>`).join('') || '<span style="color:var(--text-3);">None</span>'}</div></div>
                        <div><strong>Protocol Delta</strong><div style="font-size:11px;margin-top:4px;">${(d.protocol_deltas || []).slice(0, 8).map(p => `<div>${escapeHtml(p.protocol)}: ${p.left} → ${p.right} (${fmtDelta(p.delta)})</div>`).join('') || '<span style="color:var(--text-3);">None</span>'}</div></div>
                    </div>`;
            } catch (e) {
                el.innerHTML = `<div class="empty-state">Diff error: ${escapeHtml(e.message)}</div>`;
            }
        }

        async function loadKeylogStatus() {
            try {
                const r = await apiFetch('/api/tls/keylog');
                const d = await r.json();
                const b = document.getElementById('tlsKeylogBadge');
                if (b) {
                    b.textContent = d.active ? `ACTIVE · ${d.entries} keys${d.tshark_available ? '' : ' (install tshark)'}` : 'Inactive';
                    b.className = 'badge ' + (d.active ? 'badge-emerald' : '');
                }
            } catch (_) {}
        }

        async function uploadKeylog() {
            const f = document.getElementById('tlsKeylogFile')?.files?.[0];
            if (!f) return;
            const fd = new FormData();
            fd.append('file', f);
            const r = await apiFetch('/api/tls/keylog', { method: 'POST', body: fd });
            const d = await r.json();
            if (!r.ok) { alert(d.error || 'Keylog upload failed'); return; }
            wsTreeCache = {};
            loadKeylogStatus();
        }

        async function clearKeylog() {
            await apiFetch('/api/tls/keylog', { method: 'DELETE' });
            wsTreeCache = {};
            loadKeylogStatus();
        }

        async function loadExpertInfo() {
            try {
                const r = await apiFetch('/api/diagnostics/expert');
                const d = await r.json();
                const s = d.summary || {};
                document.getElementById('diagExpertBadge').textContent =
                    `${s.errors || 0} err · ${s.warnings || 0} warn · ${s.notes || 0} note · ${s.tcp_flows || 0} TCP flows${s.avg_handshake_rtt_ms != null ? ' · avg RTT ' + s.avg_handshake_rtt_ms + 'ms' : ''}`;
                const items = d.items || [];
                const el = document.getElementById('diagExpertContainer');
                if (!items.length) { el.innerHTML = '<div class="empty-state">No TCP/HTTP/DNS anomalies detected in current buffer.</div>'; return; }
                el.innerHTML = `<table><thead><tr><th>Pkt</th><th>Severity</th><th>Category</th><th>Flow</th><th>Summary</th></tr></thead><tbody>` +
                    items.slice(0, 120).map(it => {
                        const cls = it.severity === 'error' ? 'badge-rose' : it.severity === 'warning' ? 'badge-amber' : 'badge-sky';
                        return `<tr style="cursor:pointer;" onclick="wsJumpToPacket(${it.packet_id})">
                            <td class="mono" style="color:#ffb000;">#${escapeHtml(it.packet_id)}</td>
                            <td><span class="badge ${cls}">${escapeHtml(it.severity)}</span></td>
                            <td class="mono">${escapeHtml(it.category)}</td>
                            <td class="mono" style="font-size:11px;">${escapeHtml(it.flow)}</td>
                            <td>${escapeHtml(it.summary)}</td>
                        </tr>`;
                    }).join('') + '</tbody></table>';
            } catch (_) {}
        }

        function renderHierRows(nodes, depth) {
            return (nodes || []).map(n =>
                `<tr>
                    <td class="mono" style="padding-left:${8 + depth * 18}px;color:${depth === 0 ? '#ffb000' : '#eef4f8'};">${depth > 0 ? '└ ' : ''}${escapeHtml(n.name)}</td>
                    <td class="mono">${n.packets}</td>
                    <td class="mono">${n.pct_packets}%</td>
                    <td class="mono">${formatBytes(n.bytes)}</td>
                    <td class="mono">${n.pct_bytes}%</td>
                </tr>` + renderHierRows(n.children || [], depth + 1)
            ).join('');
        }

        async function loadProtocolHierarchy() {
            try {
                const r = await apiFetch('/api/diagnostics/hierarchy');
                const d = await r.json();
                document.getElementById('diagHierBadge').textContent = `${d.total_packets || 0} pkts · ${formatBytes(d.total_bytes || 0)}`;
                const el = document.getElementById('diagHierContainer');
                if (!(d.hierarchy || []).length) { el.innerHTML = '<div class="empty-state">No packets captured yet.</div>'; return; }
                el.innerHTML = `<table><thead><tr><th>Protocol</th><th>Frames</th><th>% Frames</th><th>Bytes</th><th>% Bytes</th></tr></thead><tbody>${renderHierRows(d.hierarchy, 0)}</tbody></table>`;
            } catch (_) {}
        }

        async function loadExportObjects() {
            try {
                const r = await apiFetch('/api/diagnostics/objects');
                const d = await r.json();
                const objs = d.objects || [];
                document.getElementById('diagObjBadge').textContent = `${objs.length} object${objs.length === 1 ? '' : 's'}`;
                const el = document.getElementById('diagObjContainer');
                if (!objs.length) { el.innerHTML = '<div class="empty-state">No HTTP objects reconstructed in current buffer.</div>'; return; }
                el.innerHTML = `<table><thead><tr><th>File</th><th>Host</th><th>Type</th><th>Size</th><th>SHA-256</th><th></th></tr></thead><tbody>` +
                    objs.map(o => `<tr>
                        <td class="mono" style="color:#ffb000;">${escapeHtml(o.filename)}</td>
                        <td class="mono">${escapeHtml(o.hostname)}</td>
                        <td class="mono" style="font-size:10.5px;">${escapeHtml(o.content_type)}</td>
                        <td class="mono">${formatBytes(o.size)}</td>
                        <td class="mono" style="font-size:10px;color:var(--text-3);" title="${escapeHtml(o.sha256)}">${escapeHtml(o.sha256.slice(0, 14))}…</td>
                        <td><a class="ws-preset-btn" href="/api/diagnostics/objects/${encodeURIComponent(o.id)}/download">Download</a></td>
                    </tr>`).join('') + '</tbody></table>';
            } catch (_) {}
        }

        async function loadIOGraph() {
            try {
                const series = [{ name: 'All Traffic', filter: '' }];
                ['ioSeries1', 'ioSeries2', 'ioSeries3'].forEach(id => {
                    const v = (document.getElementById(id)?.value || '').trim();
                    if (v) series.push({ name: v, filter: v });
                });
                const r = await apiFetch('/api/diagnostics/io-graph', {
                    method: 'POST', headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ series, bucket_sec: 1.0 }),
                });
                const d = await r.json();
                const el = document.getElementById('diagIOContainer');
                const labels = d.labels || [];
                if (!labels.length) { el.innerHTML = '<div class="empty-state">No packets to graph yet.</div>'; return; }
                const colors = ['#ffb000', '#00d4ff', '#00e68a', '#ff3355'];
                const maxY = Math.max(1, ...((d.series || []).flatMap(s => s.packets || [])));
                const W = 760, H = 190, padL = 40, padR = 14, padT = 14, padB = 26;
                const pw = W - padL - padR, ph = H - padT - padB;
                const paths = (d.series || []).map((s, si) => {
                    const pts = (s.packets || []).map((v, i) => {
                        const x = padL + (labels.length > 1 ? (i / (labels.length - 1)) * pw : pw / 2);
                        const y = padT + ph - (v / maxY) * ph;
                        return `${x.toFixed(1)},${y.toFixed(1)}`;
                    }).join(' ');
                    return `<polyline fill="none" stroke="${colors[si % colors.length]}" stroke-width="2" points="${pts}"/>`;
                }).join('');
                const legend = (d.series || []).map((s, si) =>
                    `<span style="display:inline-flex;align-items:center;gap:5px;margin-right:14px;font-family:var(--mono);font-size:11px;">
                        <span style="width:10px;height:3px;background:${colors[si % colors.length]};display:inline-block;"></span>
                        ${escapeHtml(s.name)} (${s.total})
                    </span>`
                ).join('');
                el.innerHTML = `<div style="margin-bottom:8px;">${legend}</div>
                    <svg viewBox="0 0 ${W} ${H}" style="width:100%;max-height:210px;background:#05090e;border:1px solid var(--border);">
                        <line x1="${padL}" y1="${padT}" x2="${padL}" y2="${H - padB}" stroke="#314b5e"/>
                        <line x1="${padL}" y1="${H - padB}" x2="${W - padR}" y2="${H - padB}" stroke="#314b5e"/>
                        <text x="6" y="${padT + 10}" fill="#8ea2b1" font-size="10" font-family="monospace">${maxY}</text>
                        <text x="6" y="${H - padB}" fill="#8ea2b1" font-size="10" font-family="monospace">0</text>
                        <text x="${padL}" y="${H - 8}" fill="#8ea2b1" font-size="10" font-family="monospace">${escapeHtml(labels[0] || '')}</text>
                        <text x="${W - padR - 45}" y="${H - 8}" fill="#8ea2b1" font-size="10" font-family="monospace">${escapeHtml(labels[labels.length - 1] || '')}</text>
                        ${paths}
                    </svg>`;
            } catch (_) {}
        }

        async function loadFlowDiagram() {
            try {
                const flt = (document.getElementById('flowDiagFilter')?.value || '').trim();
                const url = '/api/diagnostics/flow-diagram?limit=60' + (flt ? '&filter=' + encodeURIComponent(flt) : '');
                const r = await apiFetch(url);
                const d = await r.json();
                const el = document.getElementById('diagFlowContainer');
                if (!r.ok) { el.innerHTML = `<div class="empty-state">${escapeHtml(d.error || 'Error')}</div>`; return; }
                const hosts = d.hosts || [];
                const arrows = d.arrows || [];
                if (!hosts.length || !arrows.length) { el.innerHTML = '<div class="empty-state">No packet flows to diagram yet.</div>'; return; }
                const colW = 155, padL = 75, topH = 34, rowH = 24;
                const W = Math.max(600, padL + hosts.length * colW);
                const H = topH + arrows.length * rowH + 20;
                const colLines = hosts.map((h, i) => {
                    const x = padL + i * colW + colW / 2;
                    return `<text x="${x}" y="18" text-anchor="middle" fill="#ffb000" font-size="10.5" font-family="monospace">${escapeHtml(h)}</text>
                            <line x1="${x}" y1="${topH}" x2="${x}" y2="${H - 10}" stroke="#1a2a37" stroke-dasharray="3,3"/>`;
                }).join('');
                const arrowSvg = arrows.map((a, idx) => {
                    const y = topH + 14 + idx * rowH;
                    const x1 = padL + a.from * colW + colW / 2;
                    const x2 = padL + a.to * colW + colW / 2;
                    const col = getProtoColor(a.protocol);
                    const dir = x2 >= x1 ? 1 : -1;
                    const mid = (x1 + x2) / 2;
                    return `<g style="cursor:pointer;" onclick="wsJumpToPacket(${a.packet_id})">
                        <text x="6" y="${y + 3}" fill="#5f7482" font-size="9.5" font-family="monospace">#${a.packet_id}</text>
                        <line x1="${x1}" y1="${y}" x2="${x2}" y2="${y}" stroke="${col}" stroke-width="1.6"/>
                        <polygon points="${x2},${y} ${x2 - dir * 6},${y - 3.5} ${x2 - dir * 6},${y + 3.5}" fill="${col}"/>
                        <text x="${mid}" y="${y - 4}" text-anchor="middle" fill="#eef4f8" font-size="9.5" font-family="monospace">${escapeHtml(a.label)}</text>
                    </g>`;
                }).join('');
                el.innerHTML = `<svg width="${W}" height="${H}" style="background:#05090e;border:1px solid var(--border);">${colLines}${arrowSvg}</svg>`;
            } catch (_) {}
        }

        // ---- v3: detections & alert lifecycle ----
        let detAlertsCache = [];

        function sevClass(sev) { return 'sev-' + String(sev || 'medium').toLowerCase(); }
        function statusBadge(status) {
            const s = String(status || 'new');
            const cls = s === 'resolved' ? 'badge-emerald' : s === 'acked' ? 'badge-sky' : 'badge-rose';
            return `<span class="badge ${cls}">${escapeHtml(s)}</span>`;
        }

        async function loadDetections() {
            const params = new URLSearchParams();
            const st = document.getElementById('detStatus').value;
            const sev = document.getElementById('detSeverity').value;
            const q = document.getElementById('detQ').value.trim();
            const groupedBox = document.getElementById('detGrouped');
            const grouped = !groupedBox || groupedBox.checked;
            if (st) params.set('status', st);
            if (sev) params.set('severity', sev);
            if (q) params.set('q', q);
            if (grouped) params.set('grouped', '1');
            params.set('limit', '300');
            try {
                const [ra, rs] = await Promise.all([
                    apiFetch('/api/alerts?' + params.toString()),
                    apiFetch('/api/suppressions')
                ]);
                const d = await ra.json();
                const sups = rs.ok ? await rs.json() : [];
                detAlertsCache = d.alerts || [];
                const counts = d.counts || {};
                document.getElementById('detTotalBadge').textContent = grouped
                    ? `${detAlertsCache.length} grp` : String(detAlertsCache.length);
                document.getElementById('detCounts').textContent =
                    `new ${counts.new || 0} · acked ${counts.acked || 0} · resolved ${counts.resolved || 0}` +
                    ` · ${grouped ? 'grouped by fingerprint' : 'raw alerts'}`;
                const navDet = document.getElementById('navDetCount');
                if (navDet) navDet.textContent = String(counts.new || 0);
                document.getElementById('detAlertsContainer').innerHTML = detAlertsCache.length ? detAlertsCache.map(a => {
                    const uid = escapeHtml(a.uid || '');
                    const sevName = String(a.severity || 'medium').toLowerCase();
                    const mitre = (a.mitre || []).map(m => `<span class="mitre-chip" title="${escapeHtml(m.technique || '')} (${escapeHtml(m.tactic || '')})">${escapeHtml(m.id || m)}</span>`).join('');
                    const flow = [a.src, a.dst].filter(Boolean).join(' → ');
                    const evidence = a.evidence ? `<details style="margin-top:6px;"><summary style="cursor:pointer;color:var(--text-3);font-size:11px;">Evidence</summary><pre style="white-space:pre-wrap;font-size:10.5px;color:var(--text-2);margin-top:4px;">${escapeHtml(JSON.stringify(a.evidence, null, 2))}</pre></details>` : '';
                    const rem = a.remediation ? `<div style="margin-top:6px;font-size:11.5px;color:#a7f3d0;">Remediation: ${escapeHtml(a.remediation)}</div>` : '';
                    const note = a.note ? `<div style="margin-top:5px;font-size:11.5px;color:var(--text-1);"><strong>Note:</strong> ${escapeHtml(a.note)}</div>` : '';
                    const groupInfo = a.count > 1
                        ? `<span class="badge badge-amber" title="Grouped occurrences">×${escapeHtml(a.count)}</span>` +
                          `<span class="mono" style="font-size:9.5px;color:var(--text-3);">${escapeHtml(String(a.first_seen || '').replace('T', ' ').slice(0, 19))} → ${escapeHtml(String(a.last_seen || '').replace('T', ' ').slice(0, 19))}</span>`
                        : '';
                    const actions = canWrite() ? `<div class="det-actions">
                            ${(a.status || 'new') !== 'acked' ? `<button onclick="updateAlertStatus('${uid}','acked')">Acknowledge</button>` : ''}
                            ${(a.status || 'new') !== 'resolved' ? `<button onclick="updateAlertStatus('${uid}','resolved')">Resolve</button>` : ''}
                            ${(a.status || 'new') !== 'new' ? `<button onclick="updateAlertStatus('${uid}','new')">Reopen</button>` : ''}
                            <button onclick="noteAlert('${uid}')">Add note</button>
                            <button onclick="suppressAlert('${uid}')">Suppress rule</button>
                            ${a.src ? `<button onclick="blockHostPrompt('${escapeHtml(a.src)}','${escapeHtml(a.rule_id || a.title || 'Alert containment')}')">Block ${escapeHtml(a.src)}</button>` : ''}
                            <button style="border-color:rgba(0,212,255,.5);color:#7dd3fc;" onclick="runAIInvestigate('${uid}','${escapeHtml(a.src || '')}')">✦ AI Investigate</button>
                            ${(a.src || a.dst) ? `<button onclick="wsFilterAlert('${escapeHtml(a.src || '')}','${escapeHtml(a.dst || '')}')">Packets →</button>` : ''}
                        </div>` : `<div class="det-actions">${(a.src || a.dst) ? `<button onclick="wsFilterAlert('${escapeHtml(a.src || '')}','${escapeHtml(a.dst || '')}')">Packets →</button>` : ''}<span class="badge">read-only</span></div>`;
                    return `
                    <div class="det-alert ${sevClass(sevName)}">
                        <div style="display:flex;justify-content:space-between;gap:8px;flex-wrap:wrap;align-items:center;">
                            <div style="display:flex;align-items:center;gap:7px;flex-wrap:wrap;">
                                <span class="badge badge-${sevName === 'critical' || sevName === 'high' ? 'rose' : sevName === 'medium' ? 'amber' : 'sky'}">${escapeHtml(sevName.toUpperCase())}</span>
                                ${statusBadge(a.status)}
                                ${a.rule_id ? `<span class="mono" style="font-size:11px;color:var(--text-3);">${escapeHtml(a.rule_id)}</span>` : ''}
                                <strong style="font-size:12.5px;">${escapeHtml(a.title || a.type || 'Alert')}</strong>
                                ${groupInfo}
                            </div>
                            <span class="mono" style="font-size:10.5px;color:var(--text-3);">${escapeHtml(a.timestamp || '')}</span>
                        </div>
                        <div style="font-size:12px;color:var(--text-2);margin-top:5px;word-break:break-word;">${escapeHtml(a.message || '')}</div>
                        ${flow ? `<div class="mono" style="font-size:11px;color:var(--text-3);margin-top:5px;">${escapeHtml(flow)}</div>` : ''}
                        ${mitre ? `<div style="margin-top:6px;">${mitre}</div>` : ''}
                        ${rem}${note}${evidence}
                        ${actions}
                    </div>`;
                }).join('') : '<div class="empty-state">No alerts match these filters.</div>';
                renderSuppressions(sups);
            } catch (e) {
                document.getElementById('detAlertsContainer').innerHTML = `<div class="empty-state">Could not load alerts: ${escapeHtml(e.message)}</div>`;
            }
        }

        function renderSuppressions(sups) {
            document.getElementById('supBadge').textContent = String((sups || []).length);
            document.getElementById('supContainer').innerHTML = (sups || []).length ? `
                <table><thead><tr><th>Rule</th><th>Source</th><th>Destination</th><th>Expires</th><th>Note</th><th></th></tr></thead>
                <tbody>${sups.map(s => `<tr>
                    <td class="mono">${escapeHtml(s.rule_id || '*')}</td>
                    <td class="mono">${escapeHtml(s.src || '*')}</td>
                    <td class="mono">${escapeHtml(s.dst || '*')}</td>
                    <td class="mono">${escapeHtml(s.expires_at || s.expires || '')}</td>
                    <td>${escapeHtml(s.note || '')}</td>
                    <td><button class="icon-btn" onclick="removeSuppression('${escapeHtml(s.id)}')">Remove</button></td>
                </tr>`).join('')}</tbody></table>` : '<div class="empty-state">No active suppressions.</div>';
        }

        async function updateAlertStatus(uid, status) {
            try {
                const r = await apiFetch(`/api/alerts/${encodeURIComponent(uid)}`, {
                    method: 'PATCH', headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ status })
                });
                const d = await r.json();
                if (!r.ok) throw new Error(d.error || `HTTP ${r.status}`);
                loadDetections();
                fetchStats();
            } catch (e) { alert('Could not update alert: ' + e.message); }
        }

        async function noteAlert(uid) {
            const note = prompt('Note for this alert:');
            if (note === null) return;
            try {
                const r = await apiFetch(`/api/alerts/${encodeURIComponent(uid)}`, {
                    method: 'PATCH', headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ note })
                });
                const d = await r.json();
                if (!r.ok) throw new Error(d.error || `HTTP ${r.status}`);
                loadDetections();
            } catch (e) { alert('Could not save note: ' + e.message); }
        }

        async function suppressAlert(uid) {
            const minutesRaw = prompt('Suppress matching alerts for how many minutes?', '60');
            if (minutesRaw === null) return;
            const minutes = parseInt(minutesRaw, 10);
            if (!Number.isFinite(minutes) || minutes <= 0) { alert('Enter a positive number of minutes.'); return; }
            try {
                const r = await apiFetch(`/api/alerts/${encodeURIComponent(uid)}/suppress`, {
                    method: 'POST', headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ minutes })
                });
                const d = await r.json();
                if (!r.ok) throw new Error(d.error || `HTTP ${r.status}`);
                loadDetections();
            } catch (e) { alert('Could not suppress: ' + e.message); }
        }

        async function removeSuppression(id) {
            try {
                const r = await apiFetch(`/api/suppressions/${encodeURIComponent(id)}`, { method: 'DELETE' });
                if (!r.ok) throw new Error(`HTTP ${r.status}`);
                loadDetections();
            } catch (e) { alert('Could not remove suppression: ' + e.message); }
        }

        async function refreshRules() {
            try {
                const r = await apiFetch('/api/rules/reload', { method: 'POST' });
                const d = await r.json();
                if (!r.ok) throw new Error(d.error || `HTTP ${r.status}`);
                const msg = `${d.enabled} of ${d.total} rules enabled${d.errors && d.errors.length ? ` (${d.errors.length} errors)` : ''}`;
                const st = document.getElementById('settingsStatus');
                if (st) st.textContent = 'Rules reloaded: ' + msg;
                const badge = document.getElementById('rulesBadge');
                if (badge) badge.textContent = msg;
                if (document.getElementById('view-settings').classList.contains('active')) loadRules();
            } catch (e) { alert('Could not reload rules: ' + e.message); }
        }

        // ---- v3: settings & rules ----
        function kvCard(k, v) {
            return `<div class="kv-card"><div class="k">${escapeHtml(k)}</div><div class="v">${v}</div></div>`;
        }

        async function loadSettings() {
            try {
                const r = await apiFetch('/api/config');
                const c = await r.json();
                if (!r.ok) throw new Error(c.error || `HTTP ${r.status}`);
                document.getElementById('settingsVersion').textContent = 'v' + (c.version || '3');
                const llm = c.llm || {};
                const notify = c.notify || {};
                document.getElementById('configGrid').innerHTML = [
                    kvCard('Version', escapeHtml(c.version || '')),
                    kvCard('Listen', `<span class="mono">${escapeHtml(c.host || '')}:${escapeHtml(c.port ?? '')}</span> · ${c.tls ? 'HTTPS (TLS)' : 'HTTP'}`),
                    kvCard('Capture', `${escapeHtml(c.interface || 'default interface')}<br><span class="mono" style="font-size:11px;color:var(--text-2);">BPF: ${escapeHtml(c.bpf || 'none')}</span>`),
                    kvCard('Detection engine', `${c.detections ? 'Enabled' : 'Disabled'} · ${escapeHtml(c.rules_loaded)} rules loaded`),
                    kvCard('Persistence', `${c.persist ? 'SQLite WAL' : 'Disabled'} · ${escapeHtml(c.data_dir || '')}`),
                    kvCard('Retention', c.retention_days ? `${escapeHtml(c.retention_days)} days` : 'forever'),
                    kvCard('Allowlist', `CIDRs ${escapeHtml((c.allowlist || {}).cidrs || 0)} · Domains ${escapeHtml((c.allowlist || {}).domains || 0)} · MACs ${escapeHtml((c.allowlist || {}).macs || 0)} · Rules ${escapeHtml((c.allowlist || {}).rules || 0)}`),
                    kvCard('AI provider', `<span class="mono">${escapeHtml(llm.provider || '')}</span> · ${escapeHtml(llm.model || '')}<br><span style="color:${llm.available ? '#34d399' : '#fb7185'};font-size:11.5px;">${llm.available ? 'available' : escapeHtml(llm.error || 'not configured')}</span>`),
                    kvCard('Notifications', `${(notify.channels || []).length ? escapeHtml((notify.channels || []).join(', ')) : 'No channels configured'}<br><span style="font-size:11px;color:var(--text-2);">min severity: ${escapeHtml(notify.min_severity || '')}</span>`),
                    kvCard('Auth', `${escapeHtml((c.auth || {}).mode || 'open')}${(c.auth || {}).hashed_password ? ' · hashed password' : ''}`),
                    kvCard('Thresholds', `<span class="mono" style="font-size:11px;white-space:pre-wrap;">${escapeHtml(JSON.stringify(c.thresholds || {}, null, 1))}</span>`),
                    kvCard('Prometheus metrics', c.metrics_public ? '/metrics (public)' : '/metrics (authenticated)')
                ].join('');
                loadRules();
            } catch (e) {
                document.getElementById('configGrid').innerHTML = `<div class="empty-state">Could not load configuration: ${escapeHtml(e.message)}</div>`;
            }
        }

        async function loadRules() {
            try {
                const r = await apiFetch('/api/rules');
                const d = await r.json();
                if (!r.ok) throw new Error(d.error || `HTTP ${r.status}`);
                document.getElementById('rulesBadge').textContent = `${d.enabled} enabled / ${d.total} total`;
                document.getElementById('rulesSources').textContent = (d.sources || []).join(', ');
                const rules = d.rules || [];
                document.getElementById('rulesContainer').innerHTML = rules.length ? `
                    <table><thead><tr><th>ID</th><th>Title</th><th>Severity</th><th>MITRE</th><th>Tags</th><th>Source</th><th>Enabled</th></tr></thead>
                    <tbody>${rules.map(rule => `<tr>
                        <td class="mono">${escapeHtml(rule.id)}</td>
                        <td>${escapeHtml(rule.title || '')}<div style="font-size:11px;color:var(--text-3);">${escapeHtml(rule.description || '')}</div></td>
                        <td><span class="badge badge-${rule.severity === 'critical' || rule.severity === 'high' ? 'rose' : rule.severity === 'medium' ? 'amber' : 'sky'}">${escapeHtml(rule.severity || '')}</span></td>
                        <td>${(rule.mitre || []).map(m => `<span class="mitre-chip">${escapeHtml(m.id || m)}</span>`).join('')}</td>
                        <td>${(rule.tags || []).map(t => `<span class="chip">${escapeHtml(t)}</span>`).join(' ')}</td>
                        <td class="mono" style="font-size:10.5px;color:var(--text-3);">${escapeHtml(rule.source || '')}</td>
                        <td>${rule.enabled === false ? 'no' : 'yes'}</td>
                    </tr>`).join('')}</tbody></table>` : '<div class="empty-state">No rules loaded.</div>';
                if (d.errors && d.errors.length) {
                    document.getElementById('ruleEditorStatus').textContent = `${d.errors.length} rule file error(s): ${d.errors[0]}`;
                }
            } catch (e) {
                document.getElementById('rulesContainer').innerHTML = `<div class="empty-state">Could not load rules: ${escapeHtml(e.message)}</div>`;
            }
        }

        async function validateRuleEditor() {
            const st = document.getElementById('ruleEditorStatus');
            st.textContent = 'Validating...';
            try {
                const r = await apiFetch('/api/rules/validate', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: document.getElementById('ruleEditor').value });
                const d = await r.json();
                st.textContent = d.valid ? `Valid rule: ${(d.rules || []).map(x => x.id).join(', ')}` : 'Invalid: ' + (d.errors || [d.error]).join('; ');
            } catch (e) { st.textContent = 'Validation error: ' + e.message; }
        }

        async function saveRuleEditor() {
            const st = document.getElementById('ruleEditorStatus');
            st.textContent = 'Saving...';
            try {
                const r = await apiFetch('/api/rules', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: document.getElementById('ruleEditor').value });
                const d = await r.json();
                if (!r.ok) throw new Error(d.error || `HTTP ${r.status}`);
                st.textContent = `Saved ${d.rule.id} · ${d.reloaded} rules loaded`;
                loadRules();
            } catch (e) { st.textContent = 'Save failed: ' + e.message; }
        }

        async function testNotify() {
            const st = document.getElementById('settingsStatus');
            st.textContent = 'Sending test notification...';
            try {
                const r = await apiFetch('/api/notify/test', { method: 'POST' });
                const d = await r.json();
                if (!r.ok) throw new Error(d.error || `HTTP ${r.status}`);
                st.textContent = 'Notification results: ' + JSON.stringify(d.results);
            } catch (e) { st.textContent = 'Notification test failed: ' + e.message; }
        }

        // ---- v3: AI analyst chat ----
        let chatHistory = [];
        let chatBusy = false;
        let aiPresetsCache = {
            ollama:   { provider: 'ollama', base_url: 'http://localhost:11434', model: 'qwen2.5-coder:3b', needs_key: false },
            groq:     { provider: 'openai', base_url: 'https://api.groq.com/openai/v1', model: 'llama-3.3-70b-versatile', needs_key: true },
            gemini:   { provider: 'gemini', base_url: 'https://generativelanguage.googleapis.com/v1beta', model: 'gemini-2.0-flash', needs_key: true },
            chatgpt:  { provider: 'openai', base_url: 'https://api.openai.com/v1', model: 'gpt-4o-mini', needs_key: true },
            deepseek: { provider: 'openai', base_url: 'https://api.deepseek.com/v1', model: 'deepseek-chat', needs_key: true },
            custom:   { provider: 'openai', base_url: '', model: '', needs_key: false }
        };
        let activeAIPreset = 'ollama';

        function highlightAIPreset(presetKey) {
            activeAIPreset = presetKey || 'custom';
            document.querySelectorAll('.ai-preset-btn').forEach(btn => {
                const isAct = btn.dataset.preset === activeAIPreset;
                btn.style.borderColor = isAct ? 'var(--crimson)' : '';
                btn.style.background = isAct ? 'rgba(239,68,68,.16)' : '';
                btn.style.color = isAct ? '#fff' : '';
            });
        }

        function selectAIPreset(presetKey) {
            const p = aiPresetsCache[presetKey] || aiPresetsCache.custom;
            highlightAIPreset(presetKey);
            const provEl = document.getElementById('aiCfgProvider');
            const urlEl = document.getElementById('aiCfgBaseUrl');
            const modEl = document.getElementById('aiCfgModel');
            const keyEl = document.getElementById('aiCfgApiKey');
            if (provEl) provEl.value = p.provider || 'openai';
            if (urlEl) urlEl.value = p.base_url || '';
            if (modEl) modEl.value = p.model || '';
            if (keyEl) {
                keyEl.placeholder = p.needs_key ? 'Enter API key for ' + presetKey + ' (kept in memory only)' : 'Optional API key (leave blank for local Ollama / unauthenticated endpoint)';
            }
            const msg = document.getElementById('aiCfgMsg');
            if (msg) msg.textContent = `Preset "${presetKey}" loaded — enter your API key (if required) and click Apply & Connect.`;
        }

        async function saveAIConfig() {
            const msg = document.getElementById('aiCfgMsg');
            const payload = {
                preset: activeAIPreset,
                provider: document.getElementById('aiCfgProvider').value,
                base_url: document.getElementById('aiCfgBaseUrl').value.trim(),
                model: document.getElementById('aiCfgModel').value.trim(),
                api_key: document.getElementById('aiCfgApiKey').value.trim(),
                verify: true
            };
            if (msg) msg.textContent = 'Verifying provider & API key...';
            try {
                const r = await apiFetch('/api/ai/config', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(payload)
                });
                const d = await r.json();
                if (!r.ok) {
                    if (msg) msg.innerHTML = `<span style="color:#fb7185;">Error: ${escapeHtml(d.error || r.status)}</span>`;
                    return;
                }
                document.getElementById('aiCfgApiKey').value = '';
                renderAIStatus(d);
                if (msg) {
                    msg.innerHTML = d.available
                        ? `<span style="color:#34d399;">Connected to ${escapeHtml(d.preset || d.provider)} (${escapeHtml(d.model || '')}). Ready for analysis!</span>`
                        : `<span style="color:#ffb000;">Saved ${escapeHtml(d.preset || d.provider)} config, but provider reports: ${escapeHtml(d.error || 'unavailable')}</span>`;
                }
            } catch (e) {
                if (msg) msg.innerHTML = `<span style="color:#fb7185;">Network error: ${escapeHtml(e.message)}</span>`;
            }
        }

        async function clearAIKey() {
            const msg = document.getElementById('aiCfgMsg');
            try {
                const r = await apiFetch('/api/ai/config', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        preset: activeAIPreset,
                        provider: document.getElementById('aiCfgProvider').value,
                        base_url: document.getElementById('aiCfgBaseUrl').value.trim(),
                        model: document.getElementById('aiCfgModel').value.trim(),
                        clear_key: true
                    })
                });
                const d = await r.json();
                document.getElementById('aiCfgApiKey').value = '';
                if (r.ok) {
                    renderAIStatus(d);
                    if (msg) msg.textContent = 'API key cleared from server memory.';
                }
            } catch (e) { /* ignore */ }
        }

        function renderAIStatus(d) {
            if (d.presets) aiPresetsCache = d.presets;
            const badge = document.getElementById('aiProviderBadge');
            badge.textContent = `${d.preset || d.provider || '?'} · ${d.model || '?'}`;
            badge.className = 'badge ' + (d.available ? 'badge-emerald' : 'badge-amber');
            const keyBadge = document.getElementById('aiKeyBadge');
            if (keyBadge) {
                keyBadge.textContent = d.has_key ? 'API key loaded (in-memory)' : 'no API key set';
                keyBadge.style.color = d.has_key ? '#34d399' : 'var(--text-3)';
            }
            const pBtn = document.getElementById('aiPauseBtn');
            if (pBtn) {
                pBtn.textContent = d.paused ? 'Resume Auto-AI' : 'Pause Auto-AI';
                pBtn.style.borderColor = d.paused ? 'var(--amber)' : '';
                pBtn.style.color = d.paused ? 'var(--amber)' : '';
            }
            highlightAIPreset(d.preset || 'custom');
            const provEl = document.getElementById('aiCfgProvider');
            const urlEl = document.getElementById('aiCfgBaseUrl');
            const modEl = document.getElementById('aiCfgModel');
            if (provEl && d.provider) provEl.value = d.provider;
            if (urlEl && !urlEl.matches(':focus')) urlEl.value = d.base_url || '';
            if (modEl && !modEl.matches(':focus')) modEl.value = d.model || '';
            const dl = document.getElementById('aiModelList');
            if (dl && Array.isArray(d.models) && d.models.length) {
                dl.innerHTML = d.models.slice(0, 60).map(m => `<option value="${escapeHtml(m)}"></option>`).join('');
            }
            document.getElementById('aiStatusLine').innerHTML =
                `Provider <strong>${escapeHtml(d.preset || d.provider || '')}</strong> · model <span class="mono">${escapeHtml(d.model || '')}</span> · ` +
                (d.paused ? '<span style="color:#ffb000;">auto-analysis paused</span>' : (d.available ? '<span style="color:#34d399;">available</span>' : `<span style="color:#fb7185;">unavailable${d.error ? ': ' + escapeHtml(d.error) : ''}</span>`)) +
                (d.last_analysis ? ` · last auto analysis ${escapeHtml(new Date(d.last_analysis).toLocaleTimeString())}` : '');
        }

        async function loadAIStatus() {
            try {
                const r = await apiFetch('/api/ai/status');
                const d = await r.json();
                if (!r.ok) return;
                renderAIStatus(d);
            } catch (e) { /* ignore */ }
        }

        async function toggleAutoAI() {
            try {
                const r = await apiFetch('/api/ai/toggle', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
                if (r.ok) await loadAIStatus();
            } catch (e) { /* ignore */ }
        }

        function appendChatMsg(role, text) {
            const log = document.getElementById('chatLog');
            const div = document.createElement('div');
            div.className = 'chat-msg ' + role;
            div.textContent = text;
            log.appendChild(div);
            log.scrollTop = log.scrollHeight;
            return div;
        }

        function clearChat() {
            chatHistory = [];
            document.getElementById('chatLog').innerHTML = '<div class="chat-msg assistant">Conversation cleared. Ask me anything about the live capture.</div>';
            document.getElementById('chatStatus').textContent = '';
        }

        async function sendChat() {
            if (chatBusy) return;
            const input = document.getElementById('chatInput');
            const text = input.value.trim();
            if (!text) return;
            input.value = '';
            chatBusy = true;
            document.getElementById('chatSendBtn').disabled = true;
            appendChatMsg('user', text);
            chatHistory.push({ role: 'user', content: text });
            const out = appendChatMsg('assistant', '…');
            const status = document.getElementById('chatStatus');
            status.textContent = 'Thinking...';
            let full = '';
            try {
                const r = await apiFetch('/api/chat', {
                    method: 'POST', headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ messages: chatHistory.slice(-20), stream: true })
                });
                if (!r.ok) {
                    let msg = `HTTP ${r.status}`;
                    try { const j = await r.json(); msg = j.error || msg; } catch (e) { /* ignore */ }
                    throw new Error(msg);
                }
                const reader = r.body.getReader();
                const dec = new TextDecoder();
                let buf = '';
                while (true) {
                    const { value, done } = await reader.read();
                    if (done) break;
                    buf += dec.decode(value, { stream: true });
                    let idx;
                    while ((idx = buf.indexOf('\n\n')) >= 0) {
                        const frame = buf.slice(0, idx);
                        buf = buf.slice(idx + 2);
                        for (const line of frame.split('\n')) {
                            if (!line.startsWith('data:')) continue;
                            let obj;
                            try { obj = JSON.parse(line.slice(5).trim()); } catch (e) { continue; }
                            if (obj.delta) { full += obj.delta; out.textContent = full; document.getElementById('chatLog').scrollTop = 1e9; }
                            if (obj.error) throw new Error(obj.error);
                            if (obj.done) status.textContent = `${obj.provider || ''} · ${obj.model || ''}`;
                        }
                    }
                }
                if (full) chatHistory.push({ role: 'assistant', content: full });
                else { out.textContent = '(empty response)'; out.className = 'chat-msg error'; }
            } catch (e) {
                out.textContent = 'Error: ' + e.message;
                out.className = 'chat-msg error';
                status.textContent = '';
            } finally {
                chatBusy = false;
                document.getElementById('chatSendBtn').disabled = false;
            }
        }

        // ---- v3: incident reports ----
        async function generateIncident(fmt, preview) {
            const st = document.getElementById('reportStatus');
            const pre = document.getElementById('reportPreview');
            const frame = document.getElementById('reportFrame');
            st.textContent = 'Generating report...';
            try {
                const useAi = document.getElementById('reportAi').checked;
                const r = await apiFetch('/api/incident', {
                    method: 'POST', headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ format: fmt, ai: useAi, download: false })
                });
                const text = await r.text();
                if (!r.ok) throw new Error(text.slice(0, 200) || `HTTP ${r.status}`);
                if (fmt === 'html') {
                    pre.style.display = 'none';
                    frame.style.display = 'block';
                    frame.srcdoc = text;
                } else {
                    frame.style.display = 'none';
                    pre.style.display = 'block';
                    pre.textContent = text;
                }
                st.textContent = `Report generated (${fmt.toUpperCase()}${useAi ? ' + AI assessment' : ''}) at ${new Date().toLocaleTimeString()}`;
            } catch (e) {
                st.textContent = 'Report failed: ' + e.message;
            }
        }

        async function downloadIncident(fmt) {
            const st = document.getElementById('reportStatus');
            st.textContent = 'Preparing download...';
            try {
                const useAi = document.getElementById('reportAi').checked;
                const r = await apiFetch('/api/incident?download=1', {
                    method: 'POST', headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ format: fmt, ai: useAi, download: true })
                });
                if (!r.ok) throw new Error(`HTTP ${r.status}`);
                const blob = await r.blob();
                const url = URL.createObjectURL(blob);
                const a = document.createElement('a');
                const cd = r.headers.get('Content-Disposition') || '';
                const m = cd.match(/filename="?([^";]+)"?/);
                a.href = url;
                a.download = m ? m[1] : `netmon_incident.${fmt === 'markdown' ? 'md' : fmt}`;
                document.body.appendChild(a); a.click(); a.remove();
                setTimeout(() => URL.revokeObjectURL(url), 2000);
                st.textContent = 'Download started.';
            } catch (e) { st.textContent = 'Download failed: ' + e.message; }
        }

        // ---- v3: API tokens ----
        async function loadTokens() {
            try {
                const r = await apiFetch('/api/tokens');
                const rows = await r.json();
                if (!r.ok) throw new Error(rows.error || `HTTP ${r.status}`);
                document.getElementById('tokensContainer').innerHTML = rows.length ? `
                    <table><thead><tr><th>ID</th><th>Label</th><th>Role</th><th>Scopes</th><th>Expires</th><th>Created</th><th>Last Used</th><th>Status</th><th></th></tr></thead>
                    <tbody>${rows.map(t => `<tr>
                        <td class="mono">${escapeHtml(t.id)}</td>
                        <td>${escapeHtml(t.label || '')}</td>
                        <td>${escapeHtml(t.role || '')}</td>
                        <td class="mono" style="font-size:10.5px;">${escapeHtml(Array.isArray(t.scopes) ? t.scopes.join(', ') : 'role default')}</td>
                        <td class="mono" style="font-size:11px;">${escapeHtml(t.expires_at || 'never')}</td>
                        <td class="mono" style="font-size:11px;">${escapeHtml(t.created || '')}</td>
                        <td class="mono" style="font-size:11px;">${escapeHtml(t.last_used || 'never')}</td>
                        <td>${t.revoked ? '<span class="badge">revoked</span>' : (t.expired ? '<span class="badge badge-rose">expired</span>' : '<span class="badge badge-emerald">active</span>')}</td>
                        <td>${(t.revoked || t.expired) ? '' : `<button class="icon-btn" onclick="revokeToken(${Number(t.id)})">Revoke</button>`}</td>
                    </tr>`).join('')}</tbody></table>` : '<div class="empty-state">No API tokens yet.</div>';
            } catch (e) {
                document.getElementById('tokensContainer').innerHTML = `<div class="empty-state">Could not load tokens: ${escapeHtml(e.message)}</div>`;
            }
        }

        async function createToken() {
            const label = document.getElementById('tokenLabel').value.trim() || 'token';
            const roleEl = document.getElementById('tokenRole');
            const role = roleEl ? roleEl.value : 'viewer';
            const scopesEl = document.getElementById('tokenScopes');
            const scopes = scopesEl ? scopesEl.value.split(',').map(x => x.trim()).filter(Boolean) : [];
            const expiresEl = document.getElementById('tokenExpires');
            const expiresDays = expiresEl ? expiresEl.value.trim() : '';
            const payload = { label, role };
            if (scopes.length) payload.scopes = scopes;
            if (expiresDays) payload.expires_in_days = Number(expiresDays);
            try {
                const r = await apiFetch('/api/tokens', {
                    method: 'POST', headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(payload)
                });
                const d = await r.json();
                if (!r.ok) throw new Error(d.error || `HTTP ${r.status}`);
                const expiry = d.expires_at ? ` · expires ${escapeHtml(d.expires_at)}` : '';
                document.getElementById('newTokenBox').innerHTML = `
                    <div class="token-box">
                        <strong>New ${escapeHtml(d.role || role)} token “${escapeHtml(d.label)}” (shown once${expiry}):</strong><br>
                        <span id="newTokenValue">${escapeHtml(d.token)}</span>
                        <button class="icon-btn" style="margin-left:8px;" onclick="navigator.clipboard && navigator.clipboard.writeText(document.getElementById('newTokenValue').textContent)">Copy</button>
                    </div>`;
                document.getElementById('tokenLabel').value = '';
                if (scopesEl) scopesEl.value = '';
                if (expiresEl) expiresEl.value = '';
                loadTokens();
            } catch (e) { alert('Could not create token: ' + e.message); }
        }

        async function revokeToken(id) {
            if (!confirm('Revoke this API token? Clients using it will immediately lose access.')) return;
            try {
                const r = await apiFetch(`/api/tokens/${id}`, { method: 'DELETE' });
                if (!r.ok) throw new Error(`HTTP ${r.status}`);
                loadTokens();
            } catch (e) { alert('Could not revoke token: ' + e.message); }
        }

        // ---- Slide-Over Packet Inspector Drawer ----
        function closePacketDrawer() {
            const d = document.getElementById('pktDrawer');
            const b = document.getElementById('pktDrawerBackdrop');
            if (d) { d.classList.remove('open'); d.setAttribute('aria-hidden', 'true'); }
            if (b) b.classList.remove('open');
        }

        function formatHexLines(hexStr) {
            if (!hexStr) return '';
            const clean = String(hexStr).replace(/[^0-9a-fA-F]/g, '');
            const lines = [];
            for (let off = 0; off < Math.min(clean.length, 2048); off += 32) {
                const chunk = clean.slice(off, off + 32);
                const pairs = [];
                let ascii = '';
                for (let i = 0; i < chunk.length; i += 2) {
                    const byteHex = chunk.slice(i, i + 2);
                    pairs.push(byteHex);
                    const code = parseInt(byteHex, 16);
                    ascii += (code >= 32 && code <= 126) ? String.fromCharCode(code) : '.';
                }
                const offStr = (off / 2).toString(16).padStart(4, '0');
                lines.push(`<div class="pkt-hex-line"><span class="pkt-hex-off">${offStr}</span><span class="pkt-hex-b">${pairs.join(' ').padEnd(47, ' ')}</span><span class="pkt-hex-a">${escapeHtml(ascii)}</span></div>`);
            }
            return lines.join('');
        }

        async function loadDrawerStream(packetId) {
            const box = document.getElementById('pktDrawerStreamBox');
            if (!box) return;
            box.style.display = 'block';
            box.innerHTML = '<div style="color:#84899c;font-size:10.5px;">Loading reassembled TCP stream...</div>';
            try {
                const r = await apiFetch(`/api/packet/${packetId}/stream`);
                const d = await r.json();
                if (!r.ok || d.error) throw new Error(d.error || `HTTP ${r.status}`);
                const c2s = d.client_to_server || d.c2s || '(empty)';
                const s2c = d.server_to_client || d.s2c || '(empty)';
                box.innerHTML = `
                    <div style="margin-bottom:8px;">
                        <div style="font-size:9px;color:#fca5a5;text-transform:uppercase;margin-bottom:3px;">Client → Server (${escapeHtml(d.c2s_bytes ?? 0)} B)</div>
                        <pre class="pkt-code">${escapeHtml(c2s)}</pre>
                    </div>
                    <div>
                        <div style="font-size:9px;color:#e5e7eb;text-transform:uppercase;margin-bottom:3px;">Server → Client (${escapeHtml(d.s2c_bytes ?? 0)} B)</div>
                        <pre class="pkt-code">${escapeHtml(s2c)}</pre>
                    </div>`;
            } catch (e) {
                box.innerHTML = `<div style="color:#fca5a5;font-size:10.5px;">Stream unavailable: ${escapeHtml(e.message)}</div>`;
            }
        }

        async function openPacketDrawer(packetId) {
            const drawer = document.getElementById('pktDrawer');
            const backdrop = document.getElementById('pktDrawerBackdrop');
            const titleEl = document.getElementById('pktDrawerTitle');
            const fullLink = document.getElementById('pktDrawerFullLink');
            const body = document.getElementById('pktDrawerBody');
            if (!drawer || !body) return;

            titleEl.textContent = `Packet #${packetId}`;
            if (fullLink) fullLink.href = `/packet/${packetId}`;
            body.innerHTML = '<div class="empty-state">Loading packet inspection...</div>';
            drawer.classList.add('open');
            drawer.setAttribute('aria-hidden', 'false');
            if (backdrop) backdrop.classList.add('open');

            try {
                const r = await apiFetch(`/api/packet/${packetId}`);
                const pkt = await r.json();
                if (!r.ok || pkt.error) throw new Error(pkt.error || `HTTP ${r.status}`);

                const pc = getProtoColor(pkt.protocol);
                const kv = (k, v, hot = false) => `<div class="pkt-kv"><div class="pkt-kv-k">${k}</div><div class="pkt-kv-v ${hot ? 'hot' : ''}">${v}</div></div>`;
                const det = pkt.details || {};
                const extraItems = [];
                if (det.flags) extraItems.push(kv('TCP Flags', escapeHtml(det.flags)));
                if (det.service) extraItems.push(kv('Service', escapeHtml(det.service)));
                if (det.sni) extraItems.push(kv('TLS SNI', escapeHtml(det.sni), true));
                if (det.query) extraItems.push(kv('DNS Query', escapeHtml(det.query), true));
                if (det.tls?.ja3) extraItems.push(kv('JA3 Hash', escapeHtml(det.tls.ja3)));
                if (pkt.content_type) extraItems.push(kv('Content Type', escapeHtml(pkt.content_type)));

                let httpSection = '';
                if (pkt.http_info) {
                    const hi = pkt.http_info;
                    let hLines = '';
                    if (hi.type === 'request') {
                        hLines += `<div><strong style="color:#fca5a5;">${escapeHtml(hi.method)}</strong> ${escapeHtml(hi.path || '')}</div>`;
                        hLines += `<div>Host: <b>${escapeHtml(hi.host || '')}</b></div>`;
                        if (hi.user_agent) hLines += `<div style="color:#84899c;">UA: ${escapeHtml(hi.user_agent)}</div>`;
                    } else if (hi.type === 'response') {
                        hLines += `<div>Status: <strong style="color:#86efac;">${escapeHtml(hi.status)}</strong></div>`;
                    }
                    if (hi.headers) {
                        for (const [hk, hv] of Object.entries(hi.headers)) {
                            const sens = /^(authorization|proxy-authorization|cookie|set-cookie|x-api-key|api-key|x-auth-token)$/i.test(hk);
                            hLines += `<div style="color:#7c8194;font-size:10px;">${escapeHtml(hk)}: ${sens ? '[REDACTED]' : escapeHtml(hv)}</div>`;
                        }
                    }
                    httpSection = `<div class="pkt-sec"><div class="pkt-sec-h">HTTP Metadata</div><div class="pkt-sec-b"><div class="pkt-code">${hLines}</div></div></div>`;
                }

                let layersSection = '';
                if (pkt.layers && pkt.layers.length) {
                    layersSection = `<div class="pkt-sec"><div class="pkt-sec-h">Protocol Layers (${pkt.layers.length})</div><div class="pkt-sec-b">${
                        pkt.layers.map((layer, i) => `
                            <details class="pkt-layer" ${i < 2 ? 'open' : ''}>
                                <summary><span>${escapeHtml(layer.name || 'Layer')}</span><span style="color:#7c8194;font-size:9.5px;">${escapeHtml(layer.class || '')}</span></summary>
                                <div>${(layer.fields || []).map(f => `<div class="pkt-lf"><span class="pkt-lf-k">${escapeHtml(f.name)}</span><span class="pkt-lf-v">${escapeHtml(f.value)}</span></div>`).join('')}</div>
                            </details>`).join('')
                    }</div></div>`;
                }

                const hexHtml = pkt.raw_hex ? formatHexLines(pkt.raw_hex) : '';
                const payloadText = pkt.payload_text || pkt.payload || '';
                const isTcp = String(pkt.protocol || '').toUpperCase() === 'TCP' || String(pkt.protocol || '').toUpperCase() === 'HTTP' || String(pkt.protocol || '').toUpperCase() === 'HTTPS';

                body.innerHTML = `
                    <div class="pkt-sec">
                        <div class="pkt-sec-h">Overview <span class="chip" style="color:${pc};border-color:${pc}66;">${escapeHtml(pkt.protocol || '?')}</span></div>
                        <div class="pkt-sec-b">
                            <div class="pkt-kv-grid">
                                ${kv('Source', `${escapeHtml(pkt.src_ip || 'N/A')}:${escapeHtml(det.sport ?? '?')}`, true)}
                                ${kv('Destination', `${escapeHtml(pkt.dst_ip || 'N/A')}:${escapeHtml(det.dport ?? '?')}`, true)}
                                ${kv('Timestamp', escapeHtml(pkt.full_timestamp || pkt.timestamp || ''))}
                                ${kv('Size / Dir', `${escapeHtml(pkt.size ?? 0)} B · ${escapeHtml((pkt.direction || 'unknown').toUpperCase())}`)}
                                ${kv('Src MAC', escapeHtml(pkt.src_mac || 'N/A'))}
                                ${kv('Dst MAC', escapeHtml(pkt.dst_mac || 'N/A'))}
                                ${extraItems.join('')}
                            </div>
                        </div>
                    </div>
                    ${httpSection}
                    ${layersSection}
                    ${payloadText ? `<div class="pkt-sec"><div class="pkt-sec-h">Decoded Payload</div><div class="pkt-sec-b"><pre class="pkt-code">${escapeHtml(payloadText)}</pre></div></div>` : ''}
                    ${hexHtml ? `<div class="pkt-sec"><div class="pkt-sec-h">Frame Hex (${escapeHtml(pkt.raw_frame_len || pkt.size || 0)} B)</div><div class="pkt-sec-b"><div class="pkt-code">${hexHtml}</div></div></div>` : ''}
                    ${isTcp ? `<div class="pkt-sec"><div class="pkt-sec-h">TCP Stream</div><div class="pkt-sec-b">
                        <button class="icon-btn primary" onclick="loadDrawerStream(${Number(pkt.id)})">Follow TCP Stream</button>
                        <div id="pktDrawerStreamBox" style="display:none;margin-top:10px;"></div>
                    </div></div>` : ''}
                `;
            } catch (e) {
                body.innerHTML = `<div class="empty-state" style="color:#fca5a5;">Failed to load packet #${escapeHtml(packetId)}: ${escapeHtml(e.message)}</div>`;
            }
        }

        // ---- Phase 1-3 UI Loaders: Cases, Audit & Intel, Fleet & Scale ----
        async function loadCases() {
            const el = document.getElementById('casesContainer');
            if (!el) return;
            try {
                const r = await apiFetch('/api/cases');
                const d = await r.json();
                const list = d.cases || [];
                lastCasesCache = list;
                el.innerHTML = list.length ? list.map((c, idx) => {
                    const notesTxt = (c.notes || []).length
                        ? '\n\n--- Notes ---\n' + c.notes.map(n => `[${String(n.ts || '').slice(0, 19)}] (${n.author || 'analyst'}): ${n.text || ''}`).join('\n')
                        : '';
                    const fullBody = ((c.summary || '').trim() + notesTxt).trim();
                    const isOpen = idx === 0 || (window._expandedCaseId && window._expandedCaseId === c.id);
                    return `
                    <div class="det-alert sev-${escapeHtml(c.severity || 'high')}" id="caseCard-${escapeHtml(c.id)}">
                        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
                            <div style="display:flex;align-items:center;gap:7px;flex-wrap:wrap;">
                                <span class="badge badge-${c.severity === 'critical' || c.severity === 'high' ? 'rose' : 'amber'}">${escapeHtml((c.severity || '').toUpperCase())}</span>
                                <span class="badge badge-sky">${escapeHtml(c.status || 'open')}</span>
                                <span class="mono" style="color:#fca5a5;font-weight:700;">${escapeHtml(c.id)}</span>
                                <strong>${escapeHtml(c.title)}</strong>
                            </div>
                            <div class="det-actions" style="margin-top:0;">
                                ${fullBody ? `<button class="icon-btn" onclick="navigator.clipboard&&navigator.clipboard.writeText(document.getElementById('caseBody-${escapeHtml(c.id)}').textContent)">Copy Report</button>` : ''}
                                <a class="icon-btn" href="/api/cases/${encodeURIComponent(c.id)}/export?format=stix" target="_blank">STIX 2.1</a>
                                <a class="icon-btn" href="/api/cases/${encodeURIComponent(c.id)}/export?format=md" target="_blank">Markdown</a>
                                ${c.status !== 'closed' ? `<button onclick="updateCaseStatusUI('${escapeHtml(c.id)}','closed')">Close</button>` : ''}
                            </div>
                        </div>
                        <div class="mono" style="font-size:10.5px;color:var(--text-2);margin-top:5px;">
                            Hosts: ${escapeHtml((c.hosts || []).join(', ') || '—')} · IOCs: ${escapeHtml((c.iocs || []).join(', ') || '—')} · Notes: ${(c.notes || []).length}
                        </div>
                        ${fullBody ? `
                        <details ${isOpen ? 'open' : ''} style="margin-top:8px;">
                            <summary style="cursor:pointer;font-size:11px;color:#7dd3fc;font-weight:600;user-select:none;">Full Investigation Report</summary>
                            <pre id="caseBody-${escapeHtml(c.id)}" style="background:#06080f;border:1px solid var(--border);border-radius:var(--radius-sm);color:#e2e8f0;padding:12px 14px;white-space:pre-wrap;overflow:auto;max-height:46vh;font-family:var(--font-mono);font-size:11.5px;line-height:1.55;margin-top:6px;">${escapeHtml(fullBody)}</pre>
                        </details>` : ''}
                    </div>`;
                }).join('') : '<div class="empty-state">No incident cases created yet.</div>';
            } catch (e) {
                el.innerHTML = `<div class="empty-state">Could not load cases: ${escapeHtml(e.message)}</div>`;
            }
        }

        async function createCaseUI() {
            const title = (document.getElementById('caseTitle')?.value || '').trim();
            if (!title) { alert('Enter a case title'); return; }
            const severity = document.getElementById('caseSeverity')?.value || 'high';
            const hosts = (document.getElementById('caseHosts')?.value || '').split(',').map(s => s.trim()).filter(Boolean);
            const iocs = (document.getElementById('caseIocs')?.value || '').split(',').map(s => s.trim()).filter(Boolean);
            try {
                const r = await apiFetch('/api/cases', {
                    method: 'POST', headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ title, severity, hosts, iocs })
                });
                const d = await r.json();
                if (!r.ok) throw new Error(d.error || `HTTP ${r.status}`);
                document.getElementById('caseTitle').value = '';
                document.getElementById('caseHosts').value = '';
                document.getElementById('caseIocs').value = '';
                loadCases();
            } catch (e) { alert('Could not create case: ' + e.message); }
        }

        async function updateCaseStatusUI(cid, status) {
            try {
                const r = await apiFetch(`/api/cases/${encodeURIComponent(cid)}`, {
                    method: 'PATCH', headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ status })
                });
                if (!r.ok) throw new Error(`HTTP ${r.status}`);
                loadCases();
            } catch (e) { alert('Update failed: ' + e.message); }
        }

        async function loadAuditIntel() {
            try {
                const [rt, rb, ra] = await Promise.all([
                    apiFetch('/api/threat-intel/status'),
                    apiFetch('/api/respond/blocks'),
                    apiFetch('/api/audit-log?limit=100')
                ]);
                if (rt.ok) {
                    const ti = await rt.json();
                    const c = ti.counts || {};
                    const b = document.getElementById('tiTotalBadge');
                    if (b) b.textContent = `${c.total || 0} IOCs`;
                    document.getElementById('tiStatusGrid').innerHTML = [
                        kvCard('Total IOCs', `${c.total || 0}`),
                        kvCard('C2 IPs (Feodo)', `${c.ips || 0}`),
                        kvCard('Malicious Domains (URLhaus)', `${c.domains || 0}`),
                        kvCard('Malicious JA3 (SSLBL)', `${c.ja3s || 0}`),
                        kvCard('Last Refresh', escapeHtml(ti.last_refresh || 'Never (click Sync Feeds)'))
                    ].join('');
                }
                if (rb.ok) {
                    const bd = await rb.json();
                    const blocks = bd.blocks || [];
                    document.getElementById('blocksBadge').textContent = `${blocks.length} blocked`;
                    document.getElementById('blocksContainer').innerHTML = blocks.length ? `
                        <table><thead><tr><th>IP</th><th>Mode</th><th>Reason</th><th>Expires</th><th></th></tr></thead>
                        <tbody>${blocks.map(x => `<tr>
                            <td class="mono" style="color:#fca5a5;">${escapeHtml(x.ip)}</td>
                            <td><span class="badge">${escapeHtml(x.mode)}</span></td>
                            <td>${escapeHtml(x.reason)}</td>
                            <td class="mono">${escapeHtml(String(x.expires_at || '').slice(0, 19))}</td>
                            <td><button class="icon-btn" onclick="unblockIpUI('${escapeHtml(x.ip)}')">Unblock</button></td>
                        </tr>`).join('')}</tbody></table>` : '<div class="empty-state">No hosts currently quarantined.</div>';
                }
                if (ra.ok) {
                    const ad = await ra.json();
                    const chain = ad.chain || {};
                    const cb = document.getElementById('auditChainBadge');
                    if (cb) {
                        cb.textContent = chain.valid ? `CHAIN VALID ✓ (${chain.checked || 0})` : `CHAIN BROKEN #${chain.broken_id}`;
                        cb.className = 'badge ' + (chain.valid ? 'badge-emerald' : 'badge-rose');
                    }
                    const rows = ad.entries || [];
                    document.getElementById('auditLogContainer').innerHTML = rows.length ? `
                        <table><thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Target</th><th>Detail</th><th>Hash</th></tr></thead>
                        <tbody>${rows.map(e => `<tr>
                            <td class="mono">${escapeHtml(String(e.ts || '').slice(0, 19))}</td>
                            <td>${escapeHtml(e.actor)} (${escapeHtml(e.role)})</td>
                            <td class="mono" style="color:#fca5a5;">${escapeHtml(e.action)}</td>
                            <td class="mono">${escapeHtml(e.target)}</td>
                            <td class="mono" style="color:var(--text-2);">${escapeHtml(e.detail)}</td>
                            <td class="mono" style="color:var(--text-3);">${escapeHtml(String(e.entry_hash || '').slice(0, 12))}…</td>
                        </tr>`).join('')}</tbody></table>` : '<div class="empty-state">No audit events recorded yet.</div>';
                }
                loadFlightRecorder();
            } catch (e) { /* ignore */ }
        }

        // ---- FLIGHT RECORDER (AUTO-PCAP EVIDENCE SNAPSHOTS) ----
        async function loadFlightRecorder() {
            try {
                const r = await apiFetch('/api/recorder/snapshots');
                if (!r.ok) return;
                const d = await r.json();
                const snaps = d.snapshots || [];
                const badge = document.getElementById('recorderCountBadge');
                if (badge) badge.textContent = `${snaps.length} snapshots · min ${d.min_severity || 'critical'}`;
                const el = document.getElementById('recorderContainer');
                if (!el) return;
                el.innerHTML = snaps.length ? `
                    <table><thead><tr><th>Created</th><th>Rule / Reason</th><th>Severity</th><th>Packets</th><th>Size</th><th>SHA-256</th><th>Actions</th></tr></thead>
                    <tbody>${snaps.map(s => `<tr>
                        <td class="mono">${escapeHtml(String(s.created_at || '').slice(0, 19))}</td>
                        <td><strong>${escapeHtml(s.rule_id || 'MANUAL')}</strong> <span style="color:var(--text-2);">${escapeHtml(s.reason || '')}</span></td>
                        <td><span class="badge ${s.severity === 'critical' || s.severity === 'high' ? 'badge-rose' : 'badge-sky'}">${escapeHtml(s.severity || 'info')}</span></td>
                        <td class="mono">${escapeHtml(s.packet_count)}</td>
                        <td class="mono">${formatBytes(s.size_bytes || 0)}</td>
                        <td class="mono" style="color:var(--text-3);" title="${escapeHtml(s.sha256 || '')}">${escapeHtml(String(s.sha256 || '').slice(0, 14))}…</td>
                        <td style="white-space:nowrap;">
                            <a class="icon-btn" href="/api/recorder/snapshots/${encodeURIComponent(s.filename)}/download">Download .pcap</a>
                            <button class="icon-btn" onclick="deleteFlightSnapshotUI('${escapeHtml(s.filename)}')">Delete</button>
                        </td>
                    </tr>`).join('')}</tbody></table>` : '<div class="empty-state">No evidence snapshots recorded yet. Click Capture Snapshot Now or trigger a CRITICAL alert.</div>';
            } catch (e) { /* ignore */ }
        }

        async function captureFlightSnapshotUI() {
            try {
                const r = await apiFetch('/api/recorder/snapshot', {
                    method: 'POST', headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ reason: 'manual_soc_capture', severity: 'high' })
                });
                const d = await r.json();
                if (!r.ok) throw new Error(d.error || `HTTP ${r.status}`);
                loadFlightRecorder();
            } catch (e) { alert('Snapshot failed: ' + e.message); }
        }

        async function deleteFlightSnapshotUI(filename) {
            try {
                const r = await apiFetch(`/api/recorder/snapshots/${encodeURIComponent(filename)}`, { method: 'DELETE' });
                if (!r.ok) throw new Error(`HTTP ${r.status}`);
                loadFlightRecorder();
            } catch (e) { alert('Delete failed: ' + e.message); }
        }

        // ---- INTERACTIVE MITRE ATT&CK COVERAGE MATRIX ----
        async function loadMitreMatrix() {
            const grid = document.getElementById('mitreMatrixGrid');
            try {
                const r = await apiFetch('/api/mitre/matrix');
                if (!r.ok) return;
                const d = await r.json();
                const ab = document.getElementById('mitreActiveBadge');
                const tb = document.getElementById('mitreTotalBadge');
                if (ab) ab.textContent = `${d.active_techniques || 0} active`;
                if (tb) tb.textContent = `${d.total_techniques || 0} techniques`;
                const cols = d.columns || [];
                if (!cols.length) {
                    grid.innerHTML = '<div class="empty-state">No MITRE ATT&amp;CK mappings loaded.</div>';
                    return;
                }
                grid.innerHTML = cols.map(col => `
                    <div style="background:rgba(13,15,24,0.85);border:1px solid var(--border);border-radius:var(--radius-sm);padding:8px;">
                        <div style="display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid var(--border);padding-bottom:6px;margin-bottom:7px;">
                            <strong style="font-size:11px;text-transform:uppercase;letter-spacing:0.04em;color:#f1f5f9;">${escapeHtml(col.tactic)}</strong>
                            <span class="mono" style="font-size:10px;color:${col.total_hits > 0 ? '#fca5a5' : 'var(--text-3)'};">${col.total_hits}</span>
                        </div>
                        <div style="display:flex;flex-direction:column;gap:6px;">
                            ${col.techniques.map(t => {
                                const hot = t.hits > 0;
                                const bg = t.max_severity === 'critical' ? 'rgba(239,68,68,0.24)'
                                    : t.max_severity === 'high' ? 'rgba(245,158,11,0.18)'
                                    : t.max_severity === 'medium' ? 'rgba(0,212,255,0.14)'
                                    : 'rgba(255,255,255,0.03)';
                                const bd = t.max_severity === 'critical' ? '#ef4444'
                                    : t.max_severity === 'high' ? '#f59e0b'
                                    : t.max_severity === 'medium' ? '#00d4ff'
                                    : 'rgba(255,255,255,0.08)';
                                const firstHost = (t.hosts && t.hosts.length) ? t.hosts[0] : '';
                                return `<div onclick="${firstHost ? `wsFilterAlert('${escapeHtml(firstHost)}','')` : `showView('detections');loadDetections()`}"
                                             style="cursor:pointer;background:${bg};border:1px solid ${bd};border-radius:4px;padding:6px 7px;transition:transform .12s;"
                                             title="${escapeHtml(t.id)} · ${escapeHtml(t.name)} · Rules: ${escapeHtml((t.rules || []).join(', '))} · Click to inspect">
                                    <div style="display:flex;justify-content:space-between;align-items:center;gap:4px;">
                                        <span class="mono" style="font-size:10px;font-weight:700;color:${hot ? '#fff' : 'var(--text-2)'};">${escapeHtml(t.id)}</span>
                                        <span class="mono" style="font-size:10px;color:${hot ? '#fca5a5' : 'var(--text-3)'};">${hot ? `${t.hits} hit${t.hits === 1 ? '' : 's'}` : `${t.rule_count} rule${t.rule_count === 1 ? '' : 's'}`}</span>
                                    </div>
                                    <div style="font-size:10.5px;color:${hot ? '#f8fafc' : 'var(--text-3)'};margin-top:2px;line-height:1.25;">${escapeHtml(t.name)}</div>
                                </div>`;
                            }).join('')}
                        </div>
                    </div>
                `).join('');
            } catch (e) { /* ignore */ }
        }

        // ---- 1-CLICK AI AUTO-INVESTIGATE -> FULL REPORT + CASE BUILDER ----
        let lastCasesCache = [];

        function showCaseReportPanel({ id, title, severity, engine, mitre, iocs, decoded_payloads, report }) {
            const card = document.getElementById('aiInvestigateReportCard');
            const titleEl = document.getElementById('aiReportTitle');
            const engEl = document.getElementById('aiReportEngineBadge');
            const metaEl = document.getElementById('aiReportMeta');
            const bodyEl = document.getElementById('aiReportBody');
            const stixA = document.getElementById('aiReportStixLink');
            const mdA = document.getElementById('aiReportMdLink');
            if (!card || !bodyEl) return;
            card.style.display = 'block';
            if (titleEl) titleEl.textContent = `${id ? id + ' · ' : ''}${title || 'AI Investigation Report'}`;
            if (engEl) engEl.textContent = engine || 'AI Investigator';
            if (stixA) {
                if (id) { stixA.href = `/api/cases/${encodeURIComponent(id)}/export?format=stix`; stixA.style.display = ''; }
                else stixA.style.display = 'none';
            }
            if (mdA) {
                if (id) { mdA.href = `/api/cases/${encodeURIComponent(id)}/export?format=md`; mdA.style.display = ''; }
                else mdA.style.display = 'none';
            }
            if (metaEl) {
                const pills = [];
                if (severity) pills.push(`<span class="badge ${severity === 'critical' || severity === 'high' ? 'badge-rose' : 'badge-amber'}">${escapeHtml(String(severity).toUpperCase())}</span>`);
                (mitre || []).forEach(m => pills.push(`<span class="badge badge-sky">${escapeHtml(m)}</span>`));
                (iocs || []).slice(0, 8).forEach(ioc => pills.push(`<span class="badge" style="font-family:var(--font-mono);">IOC: ${escapeHtml(ioc)}</span>`));
                (decoded_payloads || []).forEach(p => pills.push(`<span class="badge badge-rose">DECODED DNS: "${escapeHtml(p.decoded)}"</span>`));
                metaEl.innerHTML = pills.join('');
            }
            bodyEl.textContent = report || 'No report body recorded.';
            card.scrollIntoView({ behavior: 'smooth', block: 'start' });
        }

        function viewSavedCaseReport(caseId) {
            const c = lastCasesCache.find(x => x.id === caseId);
            if (!c) return;
            const notesTxt = (c.notes || []).length
                ? '\n\n---\n### Analyst & AI Notes\n' + c.notes.map(n => `- [${String(n.ts || '').slice(0, 19)}] (${n.author || 'analyst'}): ${n.text || ''}`).join('\n')
                : '';
            showCaseReportPanel({
                id: c.id,
                title: c.title,
                severity: c.severity,
                engine: 'Saved Case Report',
                mitre: [],
                iocs: c.iocs || [],
                decoded_payloads: [],
                report: (c.summary || 'No detailed summary saved for this case.') + notesTxt
            });
        }

        function copyAIReport() {
            const txt = document.getElementById('aiReportBody')?.textContent || '';
            if (txt && navigator.clipboard) navigator.clipboard.writeText(txt);
        }

        async function runAIInvestigate(alertUid, host) {
            const card = document.getElementById('aiInvestigateReportCard');
            const bodyEl = document.getElementById('aiReportBody');
            const titleEl = document.getElementById('aiReportTitle');
            const engEl = document.getElementById('aiReportEngineBadge');
            const metaEl = document.getElementById('aiReportMeta');
            try {
                showView('cases');
                if (card && bodyEl) {
                    card.style.display = 'block';
                    if (titleEl) titleEl.textContent = 'Running Autonomous Tier-1 AI Investigation…';
                    if (engEl) engEl.textContent = 'correlating…';
                    if (metaEl) metaEl.innerHTML = '';
                    bodyEl.textContent = '✦ Correlating alerts, sanitized packets, MITRE ATT&CK techniques, DNS tunnel payloads, and generating full incident investigation report…';
                    card.scrollIntoView({ behavior: 'smooth', block: 'start' });
                }
                const r = await apiFetch('/api/ai/investigate', {
                    method: 'POST', headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ alert_uid: alertUid || '', host: host || '' })
                });
                const d = await r.json();
                if (!r.ok) throw new Error(d.error || `HTTP ${r.status}`);
                const c = d.case || {};
                window._expandedCaseId = c.id || '';
                if (card) card.style.display = 'none';
                await loadCases();
                const createdEl = c.id ? document.getElementById(`caseCard-${c.id}`) : null;
                if (createdEl) createdEl.scrollIntoView({ behavior: 'smooth', block: 'start' });
            } catch (e) {
                if (bodyEl) bodyEl.textContent = 'AI Investigation failed: ' + e.message;
                loadCases();
            }
        }

        // ---- LIVE THREAT REPLAY / ATTACK THEATER (TIME-TRAVEL MOVIE MODE) ----
        const theaterState = {
            playing: false,
            speedIdx: 1,
            speeds: [1, 2, 5, 10],
            events: [],
            cursor: 0,
            timer: null
        };

        async function loadTheaterTimeline() {
            try {
                const r = await apiFetch('/api/packets/search?limit=350');
                const pkts = r.ok ? ((await r.json()).packets || []) : [];
                const alrts = (lastData && Array.isArray(lastData.alerts)) ? lastData.alerts : [];
                const alertByHost = new Map();
                for (const a of alrts) {
                    if (a.src) alertByHost.set(a.src, a);
                }
                const evs = pkts.map(p => {
                    const al = alertByHost.get(p.src_ip);
                    const isThreat = !!(al && (p.protocol === 'ARP' || p.dst_port === 21 || p.dst_port === 23 || p.dst_port === 25 || p.dst_port === 161 || (p.dns_query && p.dns_query.length > 30) || (p.tcp_flags && String(p.tcp_flags).includes('S'))));
                    return {
                        src: p.src_ip || '',
                        dst: p.dst_ip || '',
                        proto: p.protocol || 'PKT',
                        threat: isThreat,
                        label: isThreat
                            ? `🔴 ${al.rule_id || 'ALERT'} ${p.src_ip || '?'} → ${p.dst_ip || '?'} (${p.protocol || ''})`
                            : `${p.protocol || 'PKT'} ${p.src_ip || '?'} → ${p.dst_ip || '?'}`
                    };
                });
                for (const a of alrts) {
                    evs.push({
                        src: a.src || '',
                        dst: a.dst || '',
                        proto: a.rule_id || 'ALERT',
                        threat: true,
                        label: `🔴 ${a.rule_id || 'ALERT'} ${a.title || a.type || ''} (${a.src || '?'} → ${a.dst || '?'})`
                    });
                }
                theaterState.events = evs;
                const scrub = document.getElementById('theaterScrub');
                if (scrub) { scrub.max = Math.max(1, evs.length - 1); }
            } catch (e) { /* ignore */ }
        }

        function stepAttackTheater() {
            if (!theaterState.playing || !theaterState.events.length) return;
            const ev = theaterState.events[theaterState.cursor % theaterState.events.length];
            const scrub = document.getElementById('theaterScrub');
            const ticker = document.getElementById('theaterTicker');
            if (scrub) scrub.value = theaterState.cursor;
            if (ticker) {
                ticker.textContent = `[${theaterState.cursor + 1}/${theaterState.events.length}] ${ev.label}`;
                ticker.style.color = ev.threat ? '#fca5a5' : '#7dd3fc';
            }
            if (typeof window.attackTheaterFire === 'function') {
                window.attackTheaterFire(ev.src, ev.dst, ev.threat);
            }
            theaterState.cursor = (theaterState.cursor + 1) % theaterState.events.length;
        }

        async function toggleAttackTheater() {
            const btn = document.getElementById('theaterPlayBtn');
            if (theaterState.playing) {
                theaterState.playing = false;
                if (theaterState.timer) { clearInterval(theaterState.timer); theaterState.timer = null; }
                if (btn) btn.textContent = '▶ Theater';
                return;
            }
            if (!theaterState.events.length) await loadTheaterTimeline();
            if (!theaterState.events.length) {
                const tk = document.getElementById('theaterTicker');
                if (tk) tk.textContent = 'No packets captured yet';
                return;
            }
            theaterState.playing = true;
            if (btn) btn.textContent = '⏸ Pause';
            const spd = theaterState.speeds[theaterState.speedIdx];
            theaterState.timer = setInterval(stepAttackTheater, Math.max(45, Math.round(450 / spd)));
            stepAttackTheater();
        }

        function cycleTheaterSpeed() {
            theaterState.speedIdx = (theaterState.speedIdx + 1) % theaterState.speeds.length;
            const spd = theaterState.speeds[theaterState.speedIdx];
            const btn = document.getElementById('theaterSpeedBtn');
            if (btn) btn.textContent = `${spd}×`;
            if (theaterState.playing) {
                clearInterval(theaterState.timer);
                theaterState.timer = setInterval(stepAttackTheater, Math.max(45, Math.round(450 / spd)));
            }
        }

        function scrubAttackTheater(val) {
            const idx = Math.max(0, Math.min(theaterState.events.length - 1, parseInt(val, 10) || 0));
            theaterState.cursor = idx;
            if (theaterState.events.length) {
                const ev = theaterState.events[idx];
                const ticker = document.getElementById('theaterTicker');
                if (ticker) {
                    ticker.textContent = `[${idx + 1}/${theaterState.events.length}] ${ev.label}`;
                    ticker.style.color = ev.threat ? '#fca5a5' : '#7dd3fc';
                }
                if (typeof window.attackTheaterFire === 'function') {
                    window.attackTheaterFire(ev.src, ev.dst, ev.threat);
                }
            }
        }

        async function refreshThreatIntelUI() {
            await refreshThreatIntel();
            loadAuditIntel();
        }

        async function blockIpFromUI() {
            const ip = (document.getElementById('blockIpInput')?.value || '').trim();
            const reason = (document.getElementById('blockReasonInput')?.value || '').trim() || 'Manual SOC containment';
            const mins = parseInt(document.getElementById('blockMinsInput')?.value || '60', 10) || 60;
            if (!ip) { alert('Enter a target IP'); return; }
            try {
                const r = await apiFetch('/api/respond/block', {
                    method: 'POST', headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ ip, reason, duration_minutes: mins })
                });
                const d = await r.json();
                if (!r.ok) throw new Error(d.error || `HTTP ${r.status}`);
                document.getElementById('blockIpInput').value = '';
                document.getElementById('blockReasonInput').value = '';
                loadAuditIntel();
            } catch (e) { alert('Block failed: ' + e.message); }
        }

        async function unblockIpUI(ip) {
            try {
                const r = await apiFetch(`/api/respond/block/${encodeURIComponent(ip)}`, { method: 'DELETE' });
                if (!r.ok) throw new Error(`HTTP ${r.status}`);
                loadAuditIntel();
            } catch (e) { alert('Unblock failed: ' + e.message); }
        }

        async function importRulesUI() {
            const format = document.getElementById('importRuleFmt')?.value || 'suricata';
            const content = document.getElementById('importRuleText')?.value || '';
            const st = document.getElementById('importRuleStatus');
            const pre = document.getElementById('importRulePreview');
            if (!content.trim()) { if (st) st.textContent = 'Paste a Suricata or Sigma rule first.'; return; }
            try {
                const r = await apiFetch('/api/rules/import', {
                    method: 'POST', headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ format, content })
                });
                const d = await r.json();
                if (!r.ok) throw new Error(d.error || `HTTP ${r.status}`);
                if (st) st.textContent = `Parsed ${d.count} valid rule(s)${d.errors?.length ? ` · ${d.errors.length} error(s)` : ''}`;
                if (pre) { pre.style.display = 'block'; pre.textContent = JSON.stringify(d.rules, null, 2); }
            } catch (e) { if (st) st.textContent = 'Import failed: ' + e.message; }
        }

        async function loadFleet() {
            try {
                const [rf, rs, re, rb] = await Promise.all([
                    apiFetch('/api/fleet/sensors'),
                    apiFetch('/api/storage/status'),
                    apiFetch('/api/ebpf/status'),
                    apiFetch('/api/baselines?limit=20')
                ]);
                if (rf.ok) {
                    const fd = await rf.json();
                    const sensors = fd.sensors || [];
                    document.getElementById('fleetCountBadge').textContent = `${sensors.length} sensors`;
                    document.getElementById('fleetSensorsContainer').innerHTML = sensors.length ? `
                        <table><thead><tr><th>ID</th><th>Name</th><th>Site</th><th>Status</th><th>Host / OS</th><th>Packets</th><th>Alerts</th><th></th></tr></thead>
                        <tbody>${sensors.map(s => `<tr>
                            <td class="mono">${escapeHtml(s.id)}</td>
                            <td><strong>${escapeHtml(s.name)}</strong></td>
                            <td>${escapeHtml(s.site)}</td>
                            <td><span class="badge ${s.status === 'online' ? 'badge-emerald' : 'badge-amber'}">${escapeHtml(s.status)}</span></td>
                            <td class="mono">${escapeHtml(s.hostname || '—')} ${escapeHtml(s.os || '')}</td>
                            <td class="mono">${escapeHtml((s.stats || {}).total_packets ?? 0)}</td>
                            <td class="mono">${escapeHtml((s.stats || {}).alerts ?? 0)}</td>
                            <td><button class="icon-btn" onclick="removeSensorUI('${escapeHtml(s.id)}')">Remove</button></td>
                        </tr>`).join('')}</tbody></table>` : '<div class="empty-state">No remote edge sensors registered yet.</div>';
                }
                const cards = [];
                if (rs.ok) {
                    const st = await rs.json();
                    cards.push(kvCard('Storage Backend', `<span class="mono">${escapeHtml(st.backend)}</span> · ${st.configured ? 'configured' : 'unconfigured'}`));
                }
                if (re.ok) {
                    const eb = await re.json();
                    cards.push(kvCard('eBPF / TLS Uprobe', `${escapeHtml(eb.platform)} ${escapeHtml(eb.kernel)} · BTF ${eb.btf_available ? 'yes' : 'no'} · ${eb.ready ? 'READY' : 'standby'}`));
                }
                if (rb.ok) {
                    const bl = await rb.json();
                    const hosts = bl.hosts || [];
                    const mature = hosts.filter(h => h.mature).length;
                    cards.push(kvCard('Behavioral Baselines', `${hosts.length} hosts profiled · ${mature} mature baselines`));
                }
                document.getElementById('scaleStatusGrid').innerHTML = cards.join('') || '<div class="empty-state">Unavailable</div>';
            } catch (e) { /* ignore */ }
        }

        async function registerSensorUI() {
            const name = (document.getElementById('sensorNameInput')?.value || '').trim() || 'edge-sensor';
            const site = (document.getElementById('sensorSiteInput')?.value || '').trim() || 'default';
            try {
                const r = await apiFetch('/api/fleet/register', {
                    method: 'POST', headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ name, site })
                });
                const d = await r.json();
                if (!r.ok) throw new Error(d.error || `HTTP ${r.status}`);
                document.getElementById('newSensorBox').innerHTML = `
                    <div class="token-box">
                        <strong>Sensor ${escapeHtml(d.sensor_id)} (${escapeHtml(d.name)}) key (shown once):</strong><br>
                        <span id="newSensorKey">${escapeHtml(d.sensor_key)}</span>
                        <button class="icon-btn" style="margin-left:8px;" onclick="navigator.clipboard && navigator.clipboard.writeText(document.getElementById('newSensorKey').textContent)">Copy</button>
                    </div>`;
                document.getElementById('sensorNameInput').value = '';
                loadFleet();
            } catch (e) { alert('Registration failed: ' + e.message); }
        }

        async function removeSensorUI(sid) {
            if (!confirm(`Remove sensor ${sid}?`)) return;
            try {
                const r = await apiFetch(`/api/fleet/sensors/${encodeURIComponent(sid)}`, { method: 'DELETE' });
                if (!r.ok) throw new Error(`HTTP ${r.status}`);
                loadFleet();
            } catch (e) { alert('Remove failed: ' + e.message); }
        }

        // ---- Collapsible Sidebar Menu ----
        function setSidebarHidden(hidden, persist = true) {
            const shell = document.getElementById('appShell');
            const lbl = document.getElementById('menuToggleLabel');
            if (!shell) return;
            shell.classList.toggle('sidebar-hidden', !!hidden);
            if (lbl) lbl.textContent = hidden ? 'Menu' : 'Hide';
            if (persist) {
                try { localStorage.setItem('netmon_sidebar_hidden', hidden ? '1' : '0'); } catch (e) { /* ignore */ }
            }
            setTimeout(() => window.dispatchEvent(new Event('resize')), 260);
        }

        function toggleSidebar() {
            const shell = document.getElementById('appShell');
            if (!shell) return;
            setSidebarHidden(!shell.classList.contains('sidebar-hidden'));
        }

        (function restoreSidebar() {
            try {
                if (localStorage.getItem('netmon_sidebar_hidden') === '1') setSidebarHidden(true, false);
            } catch (e) { /* ignore */ }
        })();

        // Keyboard shortcuts: Cmd/Ctrl+K command palette, '/' search, '[' toggle menu, 'Escape' close overlays
        document.addEventListener('keydown', e => {
            if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
                e.preventDefault();
                const bd = document.getElementById('cmdBackdrop');
                if (bd && bd.classList.contains('open')) closeCmdPalette();
                else openCmdPalette();
                return;
            }
            const cmdOpen = document.getElementById('cmdBackdrop')?.classList.contains('open');
            if (cmdOpen) {
                if (e.key === 'Escape') { closeCmdPalette(); return; }
                if (e.key === 'ArrowDown') { e.preventDefault(); cmdSelectedIdx = Math.min(cmdCurrentItems.length - 1, cmdSelectedIdx + 1); renderCmdList(); return; }
                if (e.key === 'ArrowUp') { e.preventDefault(); cmdSelectedIdx = Math.max(0, cmdSelectedIdx - 1); renderCmdList(); return; }
                if (e.key === 'Enter') { e.preventDefault(); execCmdItem(cmdSelectedIdx); return; }
                return;
            }
            if (e.key === 'Escape') { closePacketDrawer(); return; }
            if (document.activeElement.tagName !== 'INPUT' && document.activeElement.tagName !== 'TEXTAREA') {
                if (e.key === '/') {
                    e.preventDefault();
                    document.getElementById('globalFilter').focus();
                } else if (e.key === '[') {
                    e.preventDefault();
                    toggleSidebar();
                }
            }
        });
        document.getElementById('chatInput').addEventListener('keydown', e => {
            if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); sendChat(); }
        });

        (function setupDrop() {
            const drop = document.getElementById('pcapDrop');
            ['dragenter', 'dragover'].forEach(ev => drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.add('over'); }));
            ['dragleave', 'drop'].forEach(ev => drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.remove('over'); }));
            drop.addEventListener('drop', e => { if (e.dataTransfer.files[0]) analyzePcap(e.dataTransfer.files[0]); });
        })();

        (async function initDashboard() {
            updateTermClock();
            setInterval(updateTermClock, 1000);
            await loadSession();
            connectEvents();
            fetchStats();
            fetchAIAnalysis();
            loadJobs();
            setInterval(fetchStats, REFRESH_INTERVAL);
            setInterval(fetchAIAnalysis, AI_REFRESH_INTERVAL);
            setInterval(() => {
                if (document.getElementById('view-detections').classList.contains('active')) loadDetections();
            }, 10000);
        })();
