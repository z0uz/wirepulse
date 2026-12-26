        const packetId = Number(document.body.dataset.packetId);

        function escapeHtml(text) {
            if (text === null || text === undefined) return '';
            return String(text)
                .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
                .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
        }

        function item(label, value, cls = '') {
            return `<div class="info-item"><div class="info-label">${label}</div><div class="info-value ${cls}">${value}</div></div>`;
        }

        async function loadPacketDetails() {
            try {
                const response = await fetch(`/api/packet/${packetId}`);
                const pkt = await response.json();

                if (pkt.error) {
                    document.getElementById('content').innerHTML = `<div class="error-msg">${escapeHtml(pkt.error)}</div>`;
                    return;
                }

                const protoColors = {
                    'WireGuard': '#a78bfa', 'QUIC': '#fb923c', 'OpenVPN': '#34d399', 'IPSec': '#f472b6',
                    'DNS': '#38bdf8', 'HTTPS': '#10b981', 'HTTP': '#f59e0b', 'TCP': '#818cf8',
                    'UDP': '#22d3ee', 'ICMP': '#f87171', 'ARP': '#94a3b8'
                };
                const pc = protoColors[pkt.protocol] || '#94a3b8';

                let html = `
                    <div class="card">
                        <div class="card-header">Overview</div>
                        <div class="card-body">
                            <div class="info-grid">
                                ${item('Packet ID', '#' + escapeHtml(pkt.id), 'highlight')}
                                ${item('Timestamp', escapeHtml(pkt.timestamp) + (pkt.full_timestamp ? ' (' + escapeHtml(pkt.full_timestamp) + ')' : ''))}
                                ${item('Protocol', `<span class="protocol-badge" style="background:${pc}1f;border:1px solid ${pc}66;color:${pc};">${escapeHtml(pkt.protocol)}</span>`)}
                                ${item('Direction', escapeHtml((pkt.direction || 'unknown').toUpperCase()))}
                                ${item('Size', escapeHtml(pkt.size) + ' bytes')}
                                ${item('Content Type', escapeHtml(pkt.content_type || 'Unknown'), 'service')}
                            </div>
                        </div>
                    </div>

                    <div class="card">
                        <div class="card-header">Network Layer</div>
                        <div class="card-body">
                            <div class="info-grid">
                                ${item('Source IP', escapeHtml(pkt.src_ip || 'N/A'), 'highlight')}
                                ${item('Source Port', escapeHtml(pkt.details?.sport ?? 'N/A'))}
                                ${item('Destination IP', escapeHtml(pkt.dst_ip || 'N/A'), 'highlight')}
                                ${item('Destination Port', escapeHtml(pkt.details?.dport ?? 'N/A'))}
                                ${item('Source MAC', escapeHtml(pkt.src_mac || 'N/A'))}
                                ${item('Destination MAC', escapeHtml(pkt.dst_mac || 'N/A'))}
                                ${item('TTL / Hop Limit', escapeHtml(pkt.ttl ?? 'N/A'))}
                                ${item('IP Length', escapeHtml(pkt.ip_len ?? 'N/A'))}
                            </div>
                        </div>
                    </div>
                `;

                if (pkt.details && Object.keys(pkt.details).length) {
                    let det = '';
                    if (pkt.details.flags) det += item('TCP Flags', escapeHtml(pkt.details.flags));
                    if (pkt.details.seq) det += item('Sequence', escapeHtml(pkt.details.seq));
                    if (pkt.details.ack) det += item('Ack', escapeHtml(pkt.details.ack));
                    if (pkt.details.window) det += item('Window', escapeHtml(pkt.details.window));
                    if (pkt.details.service) det += item('Service', escapeHtml(pkt.details.service), 'service');
                    if (pkt.details.sni) det += item('TLS SNI', escapeHtml(pkt.details.sni), 'highlight');
                    if (pkt.details.query) det += item('DNS Query', escapeHtml(pkt.details.query), 'highlight');
                    if (pkt.details.note) det += `<div class="info-item" style="grid-column:1/-1;"><div class="info-label">Note</div><div class="info-value warning">${escapeHtml(pkt.details.note)}</div></div>`;
                    if (det) {
                        html += `<div class="card"><div class="card-header">Protocol Details</div><div class="card-body"><div class="info-grid">${det}</div></div></div>`;
                    }
                }

                if (pkt.http_info) {
                    let httpHtml = '';
                    if (pkt.http_info.type === 'request') {
                        httpHtml += `<div><strong style="color:#fbbf24;">${escapeHtml(pkt.http_info.method)}</strong> ${escapeHtml(pkt.http_info.path)}</div>`;
                        httpHtml += `<div>Host: <span style="color:#7dd3fc;">${escapeHtml(pkt.http_info.host)}</span></div>`;
                        httpHtml += `<div style="color:var(--text-secondary);">User-Agent: ${escapeHtml(pkt.http_info.user_agent || 'N/A')}</div>`;
                    } else if (pkt.http_info.type === 'response') {
                        httpHtml += `<div>Status: <strong style="color:#34d399;">${escapeHtml(pkt.http_info.status)}</strong></div>`;
                        httpHtml += `<div>Content-Type: ${escapeHtml(pkt.http_info.content_type || 'N/A')}</div>`;
                    }
                    if (pkt.http_info.headers) {
                        httpHtml += `<div style="margin-top:10px;color:var(--text-secondary);">Headers:</div>`;
                        for (const [k, v] of Object.entries(pkt.http_info.headers)) {
                            const isSensitive = /^(authorization|proxy-authorization|cookie|set-cookie|x-api-key|api-key|x-auth-token)$/i.test(k);
                            httpHtml += `<div style="font-size:11.5px;color:var(--text-muted);">${escapeHtml(k)}: ${isSensitive ? '[REDACTED]' : escapeHtml(v)}</div>`;
                        }
                    }
                    html += `<div class="card"><div class="card-header">HTTP Metadata</div><div class="card-body"><div class="http-box">${httpHtml}</div></div></div>`;
                }

                let emptyPayload = 'No application payload in this frame.';
                const tcpFlags = String(pkt.details?.flags || '');
                if (tcpFlags === 'S') emptyPayload = 'No application payload — TCP SYN (connection handshake only).';
                else if (tcpFlags === 'SA') emptyPayload = 'No application payload — TCP SYN-ACK handshake response.';
                else if (tcpFlags.includes('R')) emptyPayload = 'No application payload — TCP RST/control packet.';
                else if (tcpFlags.includes('F')) emptyPayload = 'No application payload — TCP FIN/teardown packet.';
                else if (tcpFlags && !tcpFlags.includes('P')) emptyPayload = 'No application payload — TCP ACK/control packet.';

                html += `
                    <div class="card">
                        <div class="card-header">Payload (${escapeHtml(pkt.payload_size || 0)} bytes)</div>
                        <div class="card-body">
                            ${pkt.payload
                                ? `<div class="code-box payload-text">${escapeHtml(pkt.payload)}</div>`
                                : `<div class="empty-msg">${escapeHtml(emptyPayload)}</div>`}
                        </div>
                    </div>
                `;

                if (pkt.hex_dump && pkt.hex_dump.length) {
                    html += `
                        <div class="card">
                            <div class="card-header">Hex Dump</div>
                            <div class="card-body">
                                <div class="code-box">
                                    ${pkt.hex_dump.map(l => `
                                        <div class="hex-line">
                                            <span class="hex-offset">${escapeHtml(l.offset)}</span>
                                            <span class="hex-bytes">${escapeHtml(l.hex)}</span>
                                            <span class="hex-ascii">${escapeHtml(l.ascii)}</span>
                                        </div>
                                    `).join('')}
                                </div>
                            </div>
                        </div>
                    `;
                }

                if (pkt.frame_redacted) {
                    html += `
                        <div class="card">
                            <div class="card-header">Raw Frame &amp; Layer Tree</div>
                            <div class="card-body"><div class="empty-msg">Raw frame withheld — cleartext credential material was detected in this packet. See the Secret Audit findings.</div></div>
                        </div>`;
                } else {
                    if (pkt.layers && pkt.layers.length) {
                        const layerHtml = pkt.layers.map((layer, i) => `
                            <details class="layer-block" ${i < 2 ? 'open' : ''}>
                                <summary><span>${escapeHtml(layer.name || layer.class || 'Layer')}</span><span style="color:var(--text-muted);font-weight:400;">${escapeHtml(layer.class || '')}</span></summary>
                                <div class="layer-fields">
                                    ${(layer.fields || []).length
                                        ? layer.fields.map(f => `<div class="layer-field"><span class="lf-name">${escapeHtml(f.name)}</span><span class="lf-val">${escapeHtml(f.value)}</span></div>`).join('')
                                        : '<div class="layer-field"><span class="lf-name">—</span><span class="lf-val">No fields</span></div>'}
                                </div>
                            </details>`).join('');
                        html += `
                            <div class="card">
                                <div class="card-header">Protocol Layers (${pkt.layers.length})</div>
                                <div class="card-body">${layerHtml}</div>
                            </div>`;
                    }
                    if (pkt.raw_hex) {
                        html += `
                            <div class="card">
                                <div class="card-header">Raw Frame Hex (${escapeHtml(pkt.raw_frame_len || pkt.size || 0)} bytes)</div>
                                <div class="card-body"><div class="code-box">${renderHex(pkt.raw_hex)}</div></div>
                            </div>`;
                    }
                }

                html += `
                    <div class="card">
                        <div class="card-header">Wireshark-Style Tools</div>
                        <div class="card-body">
                            <div class="action-row">
                                <button class="back-btn" onclick="loadDeepDecode()">Deep Dissect (tshark)</button>
                                <button class="back-btn" onclick="loadStream()">Follow TCP/UDP Stream</button>
                                <span id="toolStatus" class="decode-note"></span>
                            </div>
                            <div id="deepDecodeSection"></div>
                            <div id="streamSection"></div>
                        </div>
                    </div>`;

                document.getElementById('content').innerHTML = html;
            } catch (error) {
                document.getElementById('content').innerHTML = `<div class="error-msg">Error loading packet: ${escapeHtml(error.message)}</div>`;
            }
        }

        function renderHex(hexStr) {
            const bytes = [];
            for (let i = 0; i + 1 < hexStr.length; i += 2) bytes.push(parseInt(hexStr.slice(i, i + 2), 16));
            let rows = '';
            for (let i = 0; i < bytes.length; i += 16) {
                const chunk = bytes.slice(i, i + 16);
                const hex = chunk.map(b => b.toString(16).padStart(2, '0')).join(' ').padEnd(47, ' ');
                const ascii = chunk.map(b => (b >= 32 && b < 127) ? String.fromCharCode(b) : '.').join('');
                rows += `<div class="hex-line"><span class="hex-offset">${i.toString(16).padStart(8, '0')}</span><span class="hex-bytes">${escapeHtml(hex)}</span><span class="hex-ascii">${escapeHtml(ascii)}</span></div>`;
            }
            return rows || '<span class="decode-note">No frame bytes</span>';
        }

        async function loadDeepDecode() {
            const section = document.getElementById('deepDecodeSection');
            const status = document.getElementById('toolStatus');
            status.textContent = 'Running deep dissection...';
            section.innerHTML = '';
            try {
                const r = await fetch(`/api/packet/${packetId}/decode`);
                const d = await r.json();
                if (!r.ok) throw new Error(d.error || `HTTP ${r.status}`);
                const engine = d.engine === 'tshark' ? 'tshark / Wireshark dissectors' : (d.engine === 'redacted' ? 'redacted' : 'Scapy fallback');
                section.innerHTML = `
                    <div style="margin-top:12px;">
                        <div style="font-size:10.5px;color:var(--text-muted);margin-bottom:6px;text-transform:uppercase;letter-spacing:.06em;">Deep Dissection — ${escapeHtml(engine)}</div>
                        <pre class="code-box payload-text" style="max-height:520px;white-space:pre;">${escapeHtml(d.text || '')}</pre>
                    </div>`;
                status.textContent = '';
            } catch (e) {
                status.textContent = 'Deep decode failed: ' + e.message;
            }
        }

        async function loadStream() {
            const section = document.getElementById('streamSection');
            const status = document.getElementById('toolStatus');
            status.textContent = 'Reassembling stream...';
            section.innerHTML = '';
            try {
                const r = await fetch(`/api/stream?packet_id=${packetId}`);
                const d = await r.json();
                if (!r.ok) throw new Error(d.error || `HTTP ${r.status}`);
                const dir = d.directions || {};
                const pane = (title, x) => `
                    <div class="stream-pane">
                        <h4>${escapeHtml(title)} · ${escapeHtml(x?.bytes ?? 0)} bytes${x?.redacted ? ' · REDACTED' : ''}${x?.truncated ? ' · TRUNCATED' : ''}</h4>
                        <pre>${escapeHtml((x?.text || '').trim() || '(no data in this direction)')}</pre>
                    </div>`;
                section.innerHTML = `
                    <div class="stream-grid">
                        ${pane(`${d.client}:${d.cport} → ${d.server}:${d.sport}`, dir.c2s)}
                        ${pane(`${d.server}:${d.sport} → ${d.client}:${d.cport}`, dir.s2c)}
                    </div>`;
                status.textContent = `${d.proto.toUpperCase()} conversation · ${d.packets} packet(s)${d.redacted ? ' · secrets redacted' : ''}`;
            } catch (e) {
                status.textContent = 'Follow stream failed: ' + e.message;
            }
        }

        loadPacketDetails();
