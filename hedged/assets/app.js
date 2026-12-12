// Private Encrypted Multi-Draft (v3) & Before-vs-After ARC Portal — Web Crypto AES-256-GCM
const SESSION_KEY = 'hedged_arc_passphrase_v1';
const CHECKLIST_KEY = 'hedged_arc_checklist_v3';

const pageEl = document.body;
const PAGE_TYPE = pageEl.dataset.page || 'portal';
const REVIEWER_ID = pageEl.dataset.reviewerId || '';
const BASE_PATH = pageEl.dataset.basePath || '.';

function b64ToBytes(b64) {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

async function decryptBundle(encObj, passphrase) {
  const te = new TextEncoder();
  const baseKey = await crypto.subtle.importKey('raw', te.encode(passphrase), 'PBKDF2', false, ['deriveKey']);
  const aesKey = await crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: b64ToBytes(encObj.salt), iterations: encObj.iter, hash: 'SHA-256' },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt']
  );
  const plainBuf = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: b64ToBytes(encObj.iv) },
    aesKey,
    b64ToBytes(encObj.ct)
  );
  return JSON.parse(new TextDecoder().decode(plainBuf));
}

function escapeHtml(s) {
  return String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function inlineMd(text) {
  let out = escapeHtml(text);
  out = out.replace(/`([^`]+)`/g, '<code>$1</code>');
  out = out.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
  out = out.replace(/(?<!\*)\*([^*]+)\*(?!\*)/g, '<em>$1</em>');
  return out;
}

function renderMarkdown(md) {
  if (!md) return '';
  const lines = String(md).replace(/\r\n/g, '\n').split('\n');
  let html = '';
  let i = 0;
  while (i < lines.length) {
    const trimmed = lines[i].trim();
    if (!trimmed || trimmed === '---') { i++; continue; }
    const hm = trimmed.match(/^(#{1,4})\s+(.+)$/);
    if (hm) {
      const lvl = Math.min(hm[1].length + 1, 5);
      html += `<h${lvl}>${inlineMd(hm[2])}</h${lvl}>`;
      i++; continue;
    }
    if (trimmed.startsWith('>')) {
      const q = [];
      while (i < lines.length && lines[i].trim().startsWith('>')) { q.push(lines[i].trim().replace(/^>\s?/, '')); i++; }
      html += `<blockquote>${q.map(inlineMd).join('<br>')}</blockquote>`;
      continue;
    }
    if (trimmed.startsWith('|') && i + 1 < lines.length && lines[i + 1].trim().startsWith('|') && lines[i + 1].includes('---')) {
      const headers = trimmed.replace(/^\|/, '').replace(/\|$/, '').split('|').map((c) => c.trim());
      i += 2;
      const rows = [];
      while (i < lines.length && lines[i].trim().startsWith('|')) {
        rows.push(lines[i].trim().replace(/^\|/, '').replace(/\|$/, '').split('|').map((c) => c.trim()));
        i++;
      }
      html += `<div style="overflow-x:auto"><table><thead><tr>${headers.map((h) => `<th>${inlineMd(h)}</th>`).join('')}</tr></thead><tbody>`;
      for (const r of rows) html += `<tr>${r.map((c) => `<td>${inlineMd(c)}</td>`).join('')}</tr>`;
      html += '</tbody></table></div>';
      continue;
    }
    if (/^[-*]\s+/.test(trimmed)) {
      html += '<ul>';
      while (i < lines.length && /^[-*]\s+/.test(lines[i].trim())) { html += `<li>${inlineMd(lines[i].trim().replace(/^[-*]\s+/, ''))}</li>`; i++; }
      html += '</ul>';
      continue;
    }
    if (/^\d+\.\s+/.test(trimmed)) {
      html += '<ol>';
      while (i < lines.length && /^\d+\.\s+/.test(lines[i].trim())) { html += `<li>${inlineMd(lines[i].trim().replace(/^\d+\.\s+/, ''))}</li>`; i++; }
      html += '</ol>';
      continue;
    }
    const p = [];
    while (i < lines.length && lines[i].trim() && !lines[i].trim().startsWith('#') && !lines[i].trim().startsWith('>') && !lines[i].trim().startsWith('|') && lines[i].trim() !== '---' && !/^[-*]\s+/.test(lines[i].trim()) && !/^\d+\.\s+/.test(lines[i].trim())) {
      p.push(lines[i].trim()); i++;
    }
    html += `<p>${inlineMd(p.join(' '))}</p>`;
  }
  return html;
}

function getChecklistState() {
  try { return JSON.parse(localStorage.getItem(CHECKLIST_KEY) || '{}'); } catch { return {}; }
}

function setChecklistItem(id, checked) {
  const st = getChecklistState();
  st[id] = Boolean(checked);
  localStorage.setItem(CHECKLIST_KEY, JSON.stringify(st));
}

function renderStars(val) {
  const full = Math.floor(val);
  const half = val - full >= 0.35 ? 1 : 0;
  const empty = Math.max(0, 5 - full - half);
  return '★'.repeat(full) + (half ? '⯪' : '') + '☆'.repeat(empty);
}

function fmtDelta(val, unit = '★', invertGood = false) {
  const n = Number(val || 0);
  const sign = n > 0 ? '+' : '';
  const cls = Math.abs(n) < 0.01 ? 'delta-flat' : (invertGood ? (n < 0 ? 'delta-pos' : 'delta-neg') : (n > 0 ? 'delta-pos' : 'delta-neg'));
  return `<span class="badge ${cls}">${sign}${n.toFixed(2)}${unit}</span>`;
}

function statusPillClass(status) {
  const s = String(status || '').toLowerCase();
  if (s.includes('fix') || s.includes('resolv')) return 'status-fixed';
  if (s.includes('part') || s.includes('improv')) return 'status-partial';
  if (s.includes('new') || s.includes('regress')) return 'status-new';
  return 'status-open';
}

function heatColor(val, mode) {
  if (val == null) return { bg: '#eee', fg: '#555' };
  if (mode === 'eng_delta' || mode === 'dnf_delta') {
    const good = mode === 'eng_delta' ? val : -val;
    if (good >= 1.0) return { bg: '#2f5d44', fg: '#ffffff' };
    if (good >= 0.3) return { bg: '#cde0d3', fg: '#1d2b24' };
    if (good <= -1.0) return { bg: '#9e3a33', fg: '#ffffff' };
    if (good <= -0.3) return { bg: '#f3c6c2', fg: '#7a1f19' };
    return { bg: '#f2efe8', fg: '#4c5d54' };
  }
  if (mode === 'engagement') {
    if (val >= 8.5) return { bg: '#2f5d44', fg: '#ffffff' };
    if (val >= 7.8) return { bg: '#4e7d62', fg: '#ffffff' };
    if (val >= 7.0) return { bg: '#cde0d3', fg: '#1d2b24' };
    return { bg: '#f5e1c8', fg: '#5c3412' };
  }
  if (val <= 1.5) return { bg: '#d6e8dc', fg: '#1d442d' };
  if (val <= 2.3) return { bg: '#e9f2ec', fg: '#2b4f3a' };
  if (val <= 3.2) return { bg: '#faf0d7', fg: '#6b4d12' };
  if (val <= 4.2) return { bg: '#f8dfc2', fg: '#7c3f14' };
  return { bg: '#f3c6c2', fg: '#7a1f19' };
}

function agreeBadgeClass(agree) {
  if (String(agree).startsWith('3/3')) return 'agree-3';
  if (String(agree).startsWith('2/3')) return 'agree-2';
  return 'agree-1';
}

function getActiveView(isV3) {
  if (!isV3) return 'draft1';
  const params = new URLSearchParams(window.location.search);
  const v = params.get('view');
  if (v === 'compare' || v === 'draft2' || v === 'draft1') return v;
  return 'compare';
}

function setActiveViewUrl(view) {
  const url = new URL(window.location.href);
  url.searchParams.set('view', view);
  window.history.replaceState({}, '', url.toString());
}

function allCheckableItems(draft) {
  return [...draft.triage.objective, ...draft.triage.editorial.filter((x) => x.tier !== '1/3'), ...draft.kdp_checklist];
}

function updateProgressBadge(draft) {
  const el = document.getElementById('sidebar-progress');
  if (!el || !draft) return;
  const state = getChecklistState();
  const items = allCheckableItems(draft);
  const done = items.filter((x) => state[x.id]).length;
  el.innerHTML = `Final Draft Checklist: <strong>${done} / ${items.length}</strong> done`;
}

function buildModeBar(activeView, onSwitch) {
  return `
    <div class="mode-bar">
      <div class="mode-pills" id="v3-mode-pills">
        <button class="mode-btn ${activeView === 'compare' ? 'active' : ''}" data-view="compare" type="button">Before vs. After</button>
        <button class="mode-btn ${activeView === 'draft2' ? 'active' : ''}" data-view="draft2" type="button">Final Draft (v3)</button>
        <button class="mode-btn ${activeView === 'draft1' ? 'active' : ''}" data-view="draft1" type="button">Original Draft (v2 Archive)</button>
      </div>
      <div class="mode-meta">42 Blind Reads · 7 Personas × 2 Drafts × 3 Tracks</div>
    </div>`;
}

function buildSidebarV3(bundle, activeId, activeView) {
  const d1 = bundle.drafts.draft1;
  const d2 = bundle.drafts.draft2;
  const refDraft = activeView === 'draft1' ? d1 : d2;
  const state = getChecklistState();
  const items = allCheckableItems(d2);
  const doneCount = items.filter((x) => state[x.id]).length;
  const q = `?view=${encodeURIComponent(activeView)}`;
  const portalHref = `${BASE_PATH}/index.html${q}`;

  const links = refDraft.reviewers
    .map((r, i) => {
      const href = `${BASE_PATH}/reviewers/${r.id}.html${q}`;
      const isActive = activeId === r.id ? 'active' : '';
      const r1 = d1.reviewers[i];
      const r2 = d2.reviewers[i];
      const delta = r2.star_mean - r1.star_mean;
      const starDisplay =
        activeView === 'compare'
          ? `${r2.star_mean.toFixed(2)}★ (${delta >= 0 ? '+' : ''}${delta.toFixed(2)})`
          : `${r.star_mean.toFixed(2)}★`;
      return `
        <li>
          <a class="nav-link ${isActive}" href="${href}">
            <span class="nav-avatar" style="background:${r.accent}">${escapeHtml(r.initials)}</span>
            <span class="nav-meta">
              <span class="nav-name">${escapeHtml(r.name)}</span>
              <span class="nav-role">${escapeHtml(r.category_label)}</span>
            </span>
            <span class="nav-star" style="font-size:0.75rem">${starDisplay}</span>
          </a>
        </li>`;
    })
    .join('');

  return `
    <div class="mobile-bar">
      <strong style="font-family:var(--serif);font-size:1.1rem">${escapeHtml(bundle.meta.title)} · v3 Portal</strong>
      <button id="mobile-menu-btn" type="button">Menu</button>
    </div>
    <aside class="sidebar" id="sidebar">
      <div class="brand">
        <div class="brand-kicker">Private Multi-Draft Portal</div>
        <div class="brand-title">${escapeHtml(bundle.meta.title)}</div>
        <div class="brand-sub">by ${escapeHtml(bundle.meta.author)} · 42 Blind Reads</div>
      </div>

      <div>
        <div class="nav-section-label">Workspace Views</div>
        <ul class="nav-list">
          <li>
            <a class="nav-link ${activeId === 'portal' && activeView === 'compare' ? 'active' : ''}" href="${BASE_PATH}/index.html?view=compare">
              <span class="nav-avatar" style="background:#3f5e4d">Δ</span>
              <span class="nav-meta">
                <span class="nav-name">Before vs. After</span>
                <span class="nav-role">Draft 1 → Final Draft</span>
              </span>
            </a>
          </li>
          <li>
            <a class="nav-link ${activeId === 'portal' && activeView === 'draft2' ? 'active' : ''}" href="${BASE_PATH}/index.html?view=draft2">
              <span class="nav-avatar" style="background:#b86b2b">★</span>
              <span class="nav-meta">
                <span class="nav-name">Final Draft (v3)</span>
                <span class="nav-role">Neon · Grok 4.7 · Kimi 3.1</span>
              </span>
            </a>
          </li>
          <li>
            <a class="nav-link ${activeId === 'portal' && activeView === 'draft1' ? 'active' : ''}" href="${BASE_PATH}/index.html?view=draft1">
              <span class="nav-avatar" style="background:#5c5346">v2</span>
              <span class="nav-meta">
                <span class="nav-name">Original Draft (v2)</span>
                <span class="nav-role">Nov 25–26 Archive</span>
              </span>
            </a>
          </li>
        </ul>
      </div>

      <div>
        <div class="nav-section-label">7 ARC Personas</div>
        <ul class="nav-list">${links}</ul>
      </div>

      <div class="sidebar-footer">
        <div class="progress-pill" id="sidebar-progress">
          Final Draft Checklist: <strong>${doneCount} / ${items.length}</strong> done
        </div>
        <button class="btn-ghost-dark" id="lock-btn" type="button">Lock Portal</button>
      </div>
    </aside>`;
}

function buildHeatmapSvg(reviewers, trackKey, labels) {
  const engMeans = [];
  const dnfMeans = [];
  for (let s = 0; s < 6; s++) {
    const eVals = reviewers.map((r) => (trackKey === 'ALL' ? r.consolidated_sittings[s]?.engagement : r.tracks[trackKey]?.sittings[s]?.engagement)).filter((v) => v != null);
    const dVals = reviewers.map((r) => (trackKey === 'ALL' ? r.consolidated_sittings[s]?.dnf : r.tracks[trackKey]?.sittings[s]?.dnf)).filter((v) => v != null);
    engMeans.push(eVals.reduce((a, b) => a + b, 0) / eVals.length);
    dnfMeans.push(dVals.reduce((a, b) => a + b, 0) / dVals.length);
  }
  const W = 620, H = 140, padX = 48, padY = 20;
  const xFor = (i) => padX + (i * (W - padX * 2)) / 5;
  const yFor = (v) => H - padY - ((v - 1) / 9) * (H - padY * 2);
  const engPts = engMeans.map((v, i) => `${xFor(i).toFixed(1)},${yFor(v).toFixed(1)}`).join(' ');
  const dnfPts = dnfMeans.map((v, i) => `${xFor(i).toFixed(1)},${yFor(v).toFixed(1)}`).join(' ');

  return `
    <div class="sparkline-box">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:0.5rem;font-size:0.8rem;color:var(--ink-soft)">
        <strong>Panel Mean Trajectory (Sittings 1–6)</strong>
        <span><span style="color:#3f5e4d;font-weight:700">● Engagement</span> &nbsp; <span style="color:#9e3a33;font-weight:700">● DNF-Risk</span></span>
      </div>
      <svg viewBox="0 0 ${W} ${H}" style="width:100%;max-width:680px;height:auto;display:block">
        ${[2, 5, 8].map((v) => `<line x1="${padX}" y1="${yFor(v)}" x2="${W - padX}" y2="${yFor(v)}" stroke="#e4dccb" stroke-dasharray="3 3" /><text x="10" y="${yFor(v) + 4}" font-size="10" fill="#6e7d75">${v}</text>`).join('')}
        <polyline fill="none" stroke="#3f5e4d" stroke-width="2.6" points="${engPts}" />
        <polyline fill="none" stroke="#9e3a33" stroke-width="2.2" stroke-dasharray="5 3" points="${dnfPts}" />
        ${engMeans.map((v, i) => `<circle cx="${xFor(i)}" cy="${yFor(v)}" r="4.5" fill="#3f5e4d" /><text x="${xFor(i)}" y="${yFor(v) - 8}" text-anchor="middle" font-size="10.5" font-weight="700" fill="#1d2b24">${v.toFixed(2)}</text>`).join('')}
        ${dnfMeans.map((v, i) => `<circle cx="${xFor(i)}" cy="${yFor(v)}" r="4" fill="#9e3a33" /><text x="${xFor(i)}" y="${yFor(v) + 14}" text-anchor="middle" font-size="10" font-weight="600" fill="#9e3a33">${v.toFixed(2)}</text>`).join('')}
        ${labels.map((lbl, i) => `<text x="${xFor(i)}" y="${H - 3}" text-anchor="middle" font-size="10" fill="#4c5d54">${lbl}</text>`).join('')}
      </svg>
    </div>`;
}

function buildCompareSvg(d1Reviewers, d2Reviewers) {
  const meanOf = (revs, s, key) => {
    const vals = revs.map((r) => r.consolidated_sittings[s]?.[key]).filter((v) => v != null);
    return vals.reduce((a, b) => a + b, 0) / vals.length;
  };
  const d1Eng = [0, 1, 2, 3, 4, 5].map((s) => meanOf(d1Reviewers, s, 'engagement'));
  const d2Eng = [0, 1, 2, 3, 4, 5].map((s) => meanOf(d2Reviewers, s, 'engagement'));
  const d1Dnf = [0, 1, 2, 3, 4, 5].map((s) => meanOf(d1Reviewers, s, 'dnf'));
  const d2Dnf = [0, 1, 2, 3, 4, 5].map((s) => meanOf(d2Reviewers, s, 'dnf'));

  const W = 640, H = 155, padX = 48, padY = 22;
  const xFor = (i) => padX + (i * (W - padX * 2)) / 5;
  const yFor = (v) => H - padY - ((v - 1) / 9) * (H - padY * 2);
  const pts = (arr) => arr.map((v, i) => `${xFor(i).toFixed(1)},${yFor(v).toFixed(1)}`).join(' ');

  return `
    <div class="sparkline-box">
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:0.5rem;margin-bottom:0.5rem;font-size:0.8rem;color:var(--ink-soft)">
        <strong>Before vs. After Panel Trajectory (Sittings 1–6)</strong>
        <span>
          <span style="color:#2f5d44;font-weight:700">━━ Final Eng</span> &nbsp;
          <span style="color:#88a895;font-weight:600">┄┄ Orig Eng</span> &nbsp;
          <span style="color:#9e3a33;font-weight:700">━━ Final DNF</span> &nbsp;
          <span style="color:#d19793;font-weight:600">┄┄ Orig DNF</span>
        </span>
      </div>
      <svg viewBox="0 0 ${W} ${H}" style="width:100%;max-width:700px;height:auto;display:block">
        ${[2, 5, 8].map((v) => `<line x1="${padX}" y1="${yFor(v)}" x2="${W - padX}" y2="${yFor(v)}" stroke="#e4dccb" stroke-dasharray="3 3" /><text x="10" y="${yFor(v) + 4}" font-size="10" fill="#6e7d75">${v}</text>`).join('')}
        <polyline fill="none" stroke="#88a895" stroke-width="1.8" stroke-dasharray="4 3" points="${pts(d1Eng)}" />
        <polyline fill="none" stroke="#2f5d44" stroke-width="2.8" points="${pts(d2Eng)}" />
        <polyline fill="none" stroke="#d19793" stroke-width="1.8" stroke-dasharray="4 3" points="${pts(d1Dnf)}" />
        <polyline fill="none" stroke="#9e3a33" stroke-width="2.4" points="${pts(d2Dnf)}" />
        ${d2Eng.map((v, i) => `<circle cx="${xFor(i)}" cy="${yFor(v)}" r="4.5" fill="#2f5d44" /><text x="${xFor(i)}" y="${yFor(v) - 8}" text-anchor="middle" font-size="10.5" font-weight="700" fill="#1d2b24">${v.toFixed(2)}</text>`).join('')}
        ${d2Dnf.map((v, i) => `<circle cx="${xFor(i)}" cy="${yFor(v)}" r="4" fill="#9e3a33" /><text x="${xFor(i)}" y="${yFor(v) + 14}" text-anchor="middle" font-size="10" font-weight="600" fill="#9e3a33">${v.toFixed(2)}</text>`).join('')}
        ${['Sitting 1', 'Sitting 2', 'Sitting 3', 'Sitting 4', 'Sitting 5', 'Sitting 6'].map((lbl, i) => `<text x="${xFor(i)}" y="${H - 3}" text-anchor="middle" font-size="10" fill="#4c5d54">${lbl}</text>`).join('')}
      </svg>
    </div>`;
}

function buildLlmImplementationPlan(pkg, tierId, onlyUnchecked) {
  const tierOrder = { '2h': ['2h'], '4h': ['2h', '4h'], '6h': ['2h', '4h', '6h'] };
  const allowed = tierOrder[tierId] || ['2h'];
  const tier = (pkg.tiers || []).find((t) => t.id === tierId) || pkg.tiers[0];
  const st = getChecklistState();
  const items = (pkg.edits || []).filter((e) => allowed.includes(e.tier) && (!onlyUnchecked || !st[e.id]));
  const totalMin = items.reduce((a, b) => a + (b.minutes || 0), 0);

  const lines = [
    `# AGY Gemini Neon Editing Plan — *Hedged* (${tier.label})`,
    ``,
    `- **Target Manuscript:** \`${pkg.manuscript_file}\``,
    `- **Target KDP PDF:** \`${pkg.pdf_file}\``,
    `- **Selected Tier:** ${tier.label} (${tier.badge}) — ${items.length} edits (~${totalMin} min)`,
    `- **Zero-Cascade Guardrail:** ${pkg.zero_cascade_promise}`,
    ``,
    `## Strict Execution Rules for Editing Agent`,
    `1. Apply ONLY the exact edits listed below. Do NOT rewrite surrounding paragraphs, relocate chapters/flashbacks, or alter Jamie's voice.`,
    `2. Preserve smart curly quotes (\u201c \u201d \u2019), em-dashes (\u2014), and Markdown chapter headings verbatim.`,
    `3. After applying all manuscript edits, run grep verification for every target string and present a clean unified diff summary for Jamie's final sign-off.`,
    `4. For KDP PDF / front-back-matter items, output the exact ready-to-paste text block so Jamie can drop it into her layout document before re-exporting.`,
    ``,
    `## Concrete Edit Checklist (${items.length} Items)`,
    ``,
  ];
  items.forEach((e, idx) => {
    lines.push(`### ${idx + 1}. [${e.id}] ${e.title} (${e.location} · ~${e.minutes} min · ${e.tier.toUpperCase()})`);
    lines.push(`- **File:** \`${e.target_file}\``);
    lines.push(`- **Why Safe (Zero Cascade):** ${e.why_safe}`);
    lines.push(`- **Find:** \`${e.find}\``);
    lines.push(`- **Replace:** \`${e.replace}\``);
    lines.push(`- **Agent Instruction:** ${e.llm_instruction}`);
    lines.push(``);
  });
  return lines.join('\n');
}

function renderEditItemCard(e, state) {
  const isChecked = Boolean(state[e.id]);
  const tierBadge = e.tier === '2h' ? 'status-fixed' : (e.tier === '4h' ? 'status-partial' : 'status-new');
  return `
    <div class="triage-item ${isChecked ? 'checked' : ''}">
      <input type="checkbox" class="triage-check edit-pkg-box" data-id="${escapeHtml(e.id)}" ${isChecked ? 'checked' : ''} />
      <div>
        <div class="triage-head">
          <span class="agree-pill ${tierBadge}">${e.tier.toUpperCase()} · ~${e.minutes}m</span>
          <span class="badge badge-model">${escapeHtml(e.id)}</span>
          <span class="badge badge-pdf">${escapeHtml(e.location)}</span>
          <span class="triage-title">${escapeHtml(e.title)}</span>
        </div>
        <div class="triage-evidence" style="margin-top:0.25rem"><strong>Zero-Cascade Note:</strong> ${escapeHtml(e.why_safe)}</div>
        <div class="edit-find-replace">
          <div class="edit-box-find"><strong>Find:</strong> ${escapeHtml(e.find)}</div>
          <div class="edit-box-replace"><strong>Replace:</strong> ${escapeHtml(e.replace)}</div>
        </div>
      </div>
    </div>`;
}

function openEditingBudgetModal(pkg, initialTier) {
  let activeTier = initialTier || '2h';
  let activeTab = 'human';
  let onlyUnchecked = false;

  let backdrop = document.getElementById('edit-budget-modal');
  if (!backdrop) {
    backdrop = document.createElement('div');
    backdrop.id = 'edit-budget-modal';
    backdrop.className = 'modal-backdrop';
    document.body.appendChild(backdrop);
  }
  backdrop.hidden = false;

  function draw() {
    const tierOrder = { '2h': ['2h'], '4h': ['2h', '4h'], '6h': ['2h', '4h', '6h'] };
    const allowed = tierOrder[activeTier] || ['2h'];
    const tierObj = pkg.tiers.find((t) => t.id === activeTier) || pkg.tiers[0];
    const items = pkg.edits.filter((e) => allowed.includes(e.tier));
    const st = getChecklistState();
    const doneCnt = items.filter((e) => st[e.id]).length;
    const totalMin = items.reduce((a, b) => a + (b.minutes || 0), 0);
    const llmText = buildLlmImplementationPlan(pkg, activeTier, onlyUnchecked);

    backdrop.innerHTML = `
      <div class="modal-dialog" role="dialog" aria-modal="true" aria-label="Editing Budget Selector">
        <div class="modal-head">
          <div>
            <div style="font-size:0.74rem;text-transform:uppercase;letter-spacing:0.06em;color:var(--sage);font-weight:700">Zero-Cascade Editing Planner · Dual Human &amp; AGY Neon Suite</div>
            <h2 style="margin:0.15rem 0 0;font-family:var(--serif);font-size:1.35rem">${escapeHtml(tierObj.label)} (${items.length} Edits · ~${totalMin} min · ${doneCnt}/${items.length} done)</h2>
          </div>
          <button class="modal-close" id="close-edit-modal" type="button">✕ Close</button>
        </div>
        <div class="modal-body">
          <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:0.65rem;margin-bottom:0.9rem">
            <div class="pill-group" id="modal-tier-pills">
              ${pkg.tiers.map((t) => `<button class="filter-pill ${activeTier === t.id ? 'active' : ''}" data-tier="${t.id}" type="button">${escapeHtml(t.short_label)} (~${t.estimated_minutes}m)</button>`).join('')}
            </div>
            <div class="pill-group" id="modal-view-pills">
              <button class="filter-pill ${activeTab === 'human' ? 'active' : ''}" data-mtab="human" type="button">Jamie's Checklist</button>
              <button class="filter-pill ${activeTab === 'llm' ? 'active' : ''}" data-mtab="llm" type="button">AGY Neon LLM Plan</button>
            </div>
          </div>

          <div class="verdict-banner" style="margin:0 0 1rem;padding:0.75rem 1rem">
            <strong>${escapeHtml(tierObj.badge)}:</strong> ${escapeHtml(tierObj.subtitle)}
            <div style="font-size:0.84rem;color:var(--ink-soft);margin-top:0.25rem"><strong>Zero-Cascade Guarantee:</strong> ${escapeHtml(pkg.zero_cascade_promise)}</div>
          </div>

          ${
            activeTab === 'human'
              ? `
            <div style="display:flex;justify-content:flex-end;margin-bottom:0.75rem">
              <button class="btn-accent" id="modal-copy-llm-quick" type="button">Copy ${escapeHtml(tierObj.short_label)} AGY Neon Plan</button>
            </div>
            <div class="triage-list">${items.map((e) => renderEditItemCard(e, st)).join('')}</div>`
              : `
            <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:0.5rem;margin-bottom:0.75rem">
              <label style="font-size:0.84rem;display:flex;align-items:center;gap:0.4rem;cursor:pointer">
                <input type="checkbox" id="modal-only-unchecked" ${onlyUnchecked ? 'checked' : ''} />
                <span>Include only unchecked items</span>
              </label>
              <button class="btn-accent" id="modal-copy-llm-btn" type="button">Copy Full AGY Neon Plan to Clipboard</button>
            </div>
            <pre class="llm-plan-pre">${escapeHtml(llmText)}</pre>`
          }
        </div>
      </div>`;

    backdrop.querySelector('#close-edit-modal').addEventListener('click', () => { backdrop.hidden = true; });
    backdrop.onclick = (ev) => { if (ev.target === backdrop) backdrop.hidden = true; };
    backdrop.querySelectorAll('#modal-tier-pills .filter-pill').forEach((b) => {
      b.addEventListener('click', () => { activeTier = b.dataset.tier; draw(); });
    });
    backdrop.querySelectorAll('#modal-view-pills .filter-pill').forEach((b) => {
      b.addEventListener('click', () => { activeTab = b.dataset.mtab; draw(); });
    });
    backdrop.querySelector('#modal-only-unchecked')?.addEventListener('change', (ev) => {
      onlyUnchecked = ev.target.checked;
      draw();
    });
    const copyHandler = async (btn) => {
      try {
        await navigator.clipboard.writeText(buildLlmImplementationPlan(pkg, activeTier, onlyUnchecked));
        const orig = btn.textContent;
        btn.textContent = 'Copied to Clipboard ✓';
        setTimeout(() => { btn.textContent = orig; }, 1800);
      } catch {
        alert('Copy failed — switch to the AGY Neon LLM Plan tab and select all.');
      }
    };
    backdrop.querySelector('#modal-copy-llm-btn')?.addEventListener('click', (ev) => copyHandler(ev.currentTarget));
    backdrop.querySelector('#modal-copy-llm-quick')?.addEventListener('click', (ev) => copyHandler(ev.currentTarget));
    backdrop.querySelectorAll('.edit-pkg-box').forEach((cb) => {
      cb.addEventListener('change', (ev) => {
        setChecklistItem(ev.target.dataset.id, ev.target.checked);
        draw();
        // Sync any matching checkboxes on the main page
        document.querySelectorAll(`.edit-pkg-box[data-id="${ev.target.dataset.id}"]`).forEach((other) => {
          other.checked = ev.target.checked;
          other.closest('.triage-item')?.classList.toggle('checked', ev.target.checked);
        });
      });
    });
  }
  draw();
}

function renderComparePortal(bundle) {
  const d1 = bundle.drafts.draft1;
  const d2 = bundle.drafts.draft2;
  const comp = bundle.comparison;
  const dm = comp.manuscript_diff_meta || {};

  const ovDelta = d2.meta.overall_mean - d1.meta.overall_mean;
  const icpDelta = d2.meta.icp_mean - d1.meta.icp_mean;
  const skepDelta = d2.meta.skeptic_mean - d1.meta.skeptic_mean;

  const scorecard = comp.defect_scorecard || [];
  const fixedCnt = scorecard.filter((x) => /fix|resolv/i.test(x.status)).length;
  const partialCnt = scorecard.filter((x) => /part|improv/i.test(x.status)).length;
  const openCnt = scorecard.filter((x) => /open|persist/i.test(x.status)).length;
  const newCnt = scorecard.filter((x) => /new|regress/i.test(x.status)).length;

  const personaCards = d2.reviewers
    .map((r2, idx) => {
      const r1 = d1.reviewers[idx];
      const delta = r2.star_mean - r1.star_mean;
      const pd = comp.reviewers[r2.id] || {};
      const catClass = r2.category === 'core_icp' ? 'badge-icp' : 'badge-skeptic';
      const topWin = (pd.resolved_issues && pd.resolved_issues[0]?.issue) || (pd.improved_issues && pd.improved_issues[0]?.issue) || r2.headline;
      return `
        <a class="reviewer-card" href="${BASE_PATH}/reviewers/${r2.id}.html?view=compare">
          <div class="rc-top">
            <div class="rc-avatar" style="background:${r2.accent}">${escapeHtml(r2.initials)}</div>
            <div>
              <div class="rc-name">${escapeHtml(r2.name)}</div>
              <div class="rc-role">${escapeHtml(r2.short_role)}</div>
            </div>
          </div>
          <div class="rc-badges">
            <span class="badge ${catClass}">${escapeHtml(r2.category_label)}</span>
            <span class="badge badge-star">${r1.star_mean.toFixed(2)}★ → ${r2.star_mean.toFixed(2)}★</span>
            ${fmtDelta(delta)}
          </div>
          <div class="track-score-row">
            <span class="track-mini">Resolved: ${(pd.resolved_issues || []).length}</span>
            <span class="track-mini">Improved: ${(pd.improved_issues || []).length}</span>
            <span class="track-mini">Persisting: ${(pd.persisting_issues || []).length}</span>
          </div>
          <p class="rc-headline">“${escapeHtml(topWin)}”</p>
          <div class="rc-footer">
            <span>Compare D1 vs. Final Draft</span>
            <span>Open Persona Delta →</span>
          </div>
        </a>`;
    })
    .join('');

  document.title = `Before vs. After — ${bundle.meta.title} v3 ARC Portal`;
  document.getElementById('app').innerHTML = `
    <div class="app-shell">
      ${buildSidebarV3(bundle, 'portal', 'compare')}
      <main class="main-content">
        ${buildModeBar('compare')}

        <header class="hero">
          <span class="kicker">Before vs. After · 42 Blind Reads · Draft 1 (v2) → Final Draft (v3)</span>
          <h1><em>${escapeHtml(bundle.meta.title)}</em> — Before &amp; After Editorial Comparison</h1>
          <p class="hero-lead">
            The same 7 ARC personas completed a <strong>100% blind fresh read</strong> of Jamie's revised Final Draft across <strong>3 frontier models (Gemini 4 Neon · Grok 4.7 · Kimi K3.1 Pro)</strong> with zero knowledge of Draft 1. Below is the consolidated lift across all 42 reads, Draft 1 defect resolution audit, and manuscript diff attribution.
          </p>

          <div class="kpi-grid">
            <div class="kpi-card">
              <div class="kpi-label">Core ICP Mean (15 Reads)</div>
              <div class="delta-pair">
                <span class="delta-old">${d1.meta.icp_mean.toFixed(2)}★</span>
                <span class="delta-arrow">→</span>
                <span class="kpi-value" style="font-size:1.75rem">${d2.meta.icp_mean.toFixed(2)}★</span>
                ${fmtDelta(icpDelta)}
              </div>
              <div class="kpi-sub">5 core target personas × 3 frontier models</div>
            </div>
            <div class="kpi-card">
              <div class="kpi-label">Overall Mean (21 Reads)</div>
              <div class="delta-pair">
                <span class="delta-old">${d1.meta.overall_mean.toFixed(2)}★</span>
                <span class="delta-arrow">→</span>
                <span class="kpi-value" style="font-size:1.75rem">${d2.meta.overall_mean.toFixed(2)}★</span>
                ${fmtDelta(ovDelta)}
              </div>
              <div class="kpi-sub">Skeptics: ${d1.meta.skeptic_mean.toFixed(2)}★ → ${d2.meta.skeptic_mean.toFixed(2)}★ (${skepDelta >= 0 ? '+' : ''}${skepDelta.toFixed(2)}★)</div>
            </div>
            <div class="kpi-card">
              <div class="kpi-label">Draft 1 Issues Resolved</div>
              <div class="kpi-value" style="color:var(--sage)">${fixedCnt} / ${scorecard.length - newCnt}</div>
              <div class="kpi-sub">${partialCnt} Partial · ${openCnt} Still Open · ${newCnt} New</div>
            </div>
            <div class="kpi-card">
              <div class="kpi-label">Inter-Model Agreement (v3)</div>
              <div class="kpi-value" style="color:var(--sage)">${d2.meta.tight_count} / 7 Tight</div>
              <div class="kpi-sub">Within 0.5★ across Neon, Grok 4.7 &amp; Kimi</div>
            </div>
          </div>

          <div class="diff-meta-strip">
            <div class="diff-chip">Words: <strong>${(dm.d1_words || 107176).toLocaleString()} → ${(dm.d2_words || d2.meta.word_count).toLocaleString()} (${(dm.word_delta || 0) >= 0 ? '+' : ''}${(dm.word_delta || 0).toLocaleString()})</strong></div>
            <div class="diff-chip">Chapters: <strong>${dm.d1_chapters || 30} → ${dm.d2_chapters || d2.meta.chapters}</strong></div>
            <div class="diff-chip">Print Package: <strong>5.5"×8.5" (444p) → ${escapeHtml(d2.meta.trim)} (${d2.meta.pdf_pages}p)</strong></div>
          </div>

          <div class="verdict-banner">
            <strong>Final Draft Launch-Readiness Verdict:</strong> ${escapeHtml(comp.draft2_verdict || d2.meta.verdict)}
            ${comp.executive_takeaway ? `<div style="margin-top:0.35rem;font-size:0.9rem;color:var(--ink-soft)">${inlineMd(comp.executive_takeaway)}</div>` : ''}
          </div>
        </header>

        ${
          comp.editing_packages
            ? `
        <section class="sweep-card" id="final-2h-sweep">
          <div class="sweep-header">
            <div>
              <span class="kicker" style="margin-bottom:0.2rem;display:inline-block">Jamie's Quick-Start Finish Line · Zero Rewrite Risk</span>
              <h2 style="margin:0;font-family:var(--serif);font-size:1.45rem">Final 2-Hour Proof Sweep (9 Surgical Edits · ~105 min)</h2>
              <p style="margin:0.3rem 0 0;font-size:0.88rem;color:var(--ink-soft)">You've already cleared 11/11 Draft 1 defects. Complete these 9 isolated Find-and-Replace &amp; KDP proof checks to publish cleanly—zero plot changes, zero cascading dependencies.</p>
            </div>
            <div class="sweep-actions">
              <button class="btn-accent" id="btn-open-budget-modal" type="button">Choose Editing Budget (2h / 4h / 6h)</button>
              <button class="btn-outline" id="btn-copy-2h-llm" type="button">Copy 2h AGY Neon Plan</button>
            </div>
          </div>
          <div class="triage-list" id="sweep-2h-list"></div>
        </section>

        <section class="section-block" id="editorial-overview">
          <div class="section-header">
            <h2>Editorial Overview — All Proposed Safe Edits (2h / 4h / 6h)</h2>
            <span class="section-sub">Click any budget tier below to open the interactive dual-purpose modal (Jamie's Checklist + Copyable AGY Gemini Neon Plan)</span>
          </div>
          <div class="tier-cards-grid" id="tier-cards-grid"></div>
          <div class="controls-bar">
            <div class="pill-group" id="eo-filters">
              <button class="filter-pill active" data-tier="ALL" type="button">All Safe Edits (${comp.editing_packages.edits.length})</button>
              <button class="filter-pill" data-tier="2h" type="button">2-Hour Floor (${comp.editing_packages.edits.filter((e) => e.tier === '2h').length})</button>
              <button class="filter-pill" data-tier="4h" type="button">4-Hour Additions (${comp.editing_packages.edits.filter((e) => e.tier === '4h').length})</button>
              <button class="filter-pill" data-tier="6h" type="button">6-Hour Additions (${comp.editing_packages.edits.filter((e) => e.tier === '6h').length})</button>
            </div>
            <button class="btn-outline" id="btn-open-budget-modal-2" type="button">Open 2h / 4h / 6h Modal</button>
          </div>
          <div class="triage-list" id="editorial-overview-list"></div>
        </section>`
            : ''
        }

        <section class="section-block" id="persona-deltas">
          <div class="section-header">
            <h2>Per-Persona Before vs. After Shifts (7 Readers)</h2>
            <span class="section-sub">Click any persona to inspect their side-by-side Draft 1 vs. Final Draft breakdown</span>
          </div>
          <div class="reviewer-grid">${personaCards}</div>
        </section>

        <section class="section-block" id="defect-scorecard">
          <div class="section-header">
            <h2>Draft 1 Defect &amp; Priority Resolution Scorecard</h2>
            <span class="section-sub">Every major Draft 1 objective defect and 3/3–2/3 editorial priority audited against Final Draft blind reads</span>
          </div>
          <div class="controls-bar">
            <div class="pill-group" id="sc-filters">
              <button class="filter-pill active" data-filter="ALL" type="button">All (${scorecard.length})</button>
              <button class="filter-pill" data-filter="FIXED" type="button">Fixed (${fixedCnt})</button>
              <button class="filter-pill" data-filter="PARTIAL" type="button">Partial (${partialCnt})</button>
              <button class="filter-pill" data-filter="OPEN" type="button">Still Open (${openCnt})</button>
              <button class="filter-pill" data-filter="NEW" type="button">New Friction (${newCnt})</button>
            </div>
            <input class="search-input" id="sc-search" type="search" placeholder="Search issue, chapter, or ID…" />
          </div>
          <div class="triage-list" id="scorecard-list"></div>
        </section>

        <section class="section-block" id="compare-heatmap">
          <div class="section-header">
            <h2>Before vs. After 6-Sitting Pacing Heatmap</h2>
            <div class="pill-group" id="cmp-hm-toggle">
              <button class="filter-pill active" data-mode="eng_delta" type="button">Engagement Δ</button>
              <button class="filter-pill" data-mode="dnf_delta" type="button">DNF-Risk Δ</button>
              <button class="filter-pill" data-mode="d2_eng" type="button">Final Eng</button>
              <button class="filter-pill" data-mode="d1_eng" type="button">Original Eng</button>
            </div>
          </div>
          <div class="heatmap-wrap" id="compare-heatmap-wrap"></div>
        </section>

        <section class="section-block" id="full-comparison">
          <div class="section-header">
            <h2>Manuscript Diff Attribution &amp; Model-Cohort Calibration</h2>
            <span class="section-sub">Neon Stage 2 Master Before-vs-After Dossier</span>
          </div>
          <div class="prose-card md-body">${renderMarkdown(comp.dossier_md)}</div>
        </section>
      </main>
    </div>`;

  // Wire Final 2-Hour Proof Sweep & Editorial Overview (2h / 4h / 6h Modal)
  if (comp.editing_packages) {
    const pkg = comp.editing_packages;
    function wireEditBoxes(container) {
      container.querySelectorAll('.edit-pkg-box').forEach((cb) => {
        cb.addEventListener('change', (ev) => {
          setChecklistItem(ev.target.dataset.id, ev.target.checked);
          document.querySelectorAll(`.edit-pkg-box[data-id="${ev.target.dataset.id}"]`).forEach((other) => {
            other.checked = ev.target.checked;
            other.closest('.triage-item')?.classList.toggle('checked', ev.target.checked);
          });
        });
      });
    }

    const sweepEl = document.getElementById('sweep-2h-list');
    const st0 = getChecklistState();
    sweepEl.innerHTML = pkg.edits.filter((e) => e.tier === '2h').map((e) => renderEditItemCard(e, st0)).join('');
    wireEditBoxes(sweepEl);

    const tierGrid = document.getElementById('tier-cards-grid');
    tierGrid.innerHTML = pkg.tiers
      .map((t) => {
        const order = { '2h': ['2h'], '4h': ['2h', '4h'], '6h': ['2h', '4h', '6h'] }[t.id];
        const count = pkg.edits.filter((e) => order.includes(e.tier)).length;
        return `
          <div class="tier-card" data-open-tier="${t.id}">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:0.5rem">
              <span class="badge ${t.id === '2h' ? 'status-fixed' : (t.id === '4h' ? 'status-partial' : 'status-new')}">${escapeHtml(t.badge)}</span>
              <span style="font-size:0.78rem;font-weight:700;color:var(--ink-soft)">${count} edits · ~${t.estimated_minutes} min</span>
            </div>
            <div class="tier-card-title">${escapeHtml(t.label)}</div>
            <div style="font-size:0.83rem;color:var(--ink-soft)">${escapeHtml(t.subtitle)}</div>
            <div style="margin-top:auto;padding-top:0.5rem;font-size:0.8rem;font-weight:700;color:var(--sage)">Open ${escapeHtml(t.short_label)} Modal &amp; AGY Plan →</div>
          </div>`;
      })
      .join('');
    tierGrid.querySelectorAll('.tier-card').forEach((card) => {
      card.addEventListener('click', () => openEditingBudgetModal(pkg, card.dataset.openTier));
    });

    let eoTier = 'ALL';
    function renderEditorialOverview() {
      const st = getChecklistState();
      const el = document.getElementById('editorial-overview-list');
      const list = pkg.edits.filter((e) => eoTier === 'ALL' || e.tier === eoTier);
      el.innerHTML = list.map((e) => renderEditItemCard(e, st)).join('');
      wireEditBoxes(el);
    }
    renderEditorialOverview();

    document.querySelectorAll('#eo-filters .filter-pill').forEach((btn) => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('#eo-filters .filter-pill').forEach((b) => b.classList.remove('active'));
        btn.classList.add('active');
        eoTier = btn.dataset.tier;
        renderEditorialOverview();
      });
    });

    document.getElementById('btn-open-budget-modal')?.addEventListener('click', () => openEditingBudgetModal(pkg, '2h'));
    document.getElementById('btn-open-budget-modal-2')?.addEventListener('click', () => openEditingBudgetModal(pkg, '2h'));
    document.getElementById('btn-copy-2h-llm')?.addEventListener('click', async (ev) => {
      const btn = ev.currentTarget;
      try {
        await navigator.clipboard.writeText(buildLlmImplementationPlan(pkg, '2h', false));
        const orig = btn.textContent;
        btn.textContent = 'Copied 2h Plan ✓';
        setTimeout(() => { btn.textContent = orig; }, 1800);
      } catch {
        openEditingBudgetModal(pkg, '2h');
      }
    });
  }

  // Wire Scorecard Filters
  let scFilter = 'ALL';
  let scSearch = '';
  function renderScorecard() {
    const q = scSearch.trim().toLowerCase();
    const list = scorecard.filter((item) => {
      const st = String(item.status || '').toLowerCase();
      if (scFilter === 'FIXED' && !/fix|resolv/.test(st)) return false;
      if (scFilter === 'PARTIAL' && !/part|improv/.test(st)) return false;
      if (scFilter === 'OPEN' && !/open|persist/.test(st)) return false;
      if (scFilter === 'NEW' && !/new|regress/.test(st)) return false;
      if (q && !`${item.id} ${item.issue} ${item.d2_outcome} ${item.diff_attribution || ''}`.toLowerCase().includes(q)) return false;
      return true;
    });
    const el = document.getElementById('scorecard-list');
    if (!list.length) {
      el.innerHTML = `<div class="prose-card" style="text-align:center;color:var(--ink-muted)">No items match this filter.</div>`;
      return;
    }
    el.innerHTML = list
      .map(
        (item) => `
      <div class="triage-item" style="grid-template-columns:1fr">
        <div>
          <div class="triage-head">
            <span class="agree-pill ${statusPillClass(item.status)}">${escapeHtml(item.status)}</span>
            <span class="badge badge-model">${escapeHtml(item.id || '')}</span>
            <span class="triage-title">${inlineMd(item.issue)}</span>
          </div>
          <div class="triage-evidence"><strong>Final Draft Outcome:</strong> ${inlineMd(item.d2_outcome)}</div>
          ${item.diff_attribution ? `<div class="triage-rec"><strong>Manuscript Revision:</strong> ${inlineMd(item.diff_attribution)}</div>` : ''}
        </div>
      </div>`
      )
      .join('');
  }
  renderScorecard();
  document.querySelectorAll('#sc-filters .filter-pill').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('#sc-filters .filter-pill').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      scFilter = btn.dataset.filter;
      renderScorecard();
    });
  });
  document.getElementById('sc-search').addEventListener('input', (e) => { scSearch = e.target.value; renderScorecard(); });

  // Wire Comparison Heatmap
  let cmpMode = 'eng_delta';
  function renderCmpHeatmap() {
    const wrap = document.getElementById('compare-heatmap-wrap');
    const rows = d2.reviewers
      .map((r2, idx) => {
        const r1 = d1.reviewers[idx];
        const cells = [0, 1, 2, 3, 4, 5]
          .map((s) => {
            const e1 = r1.consolidated_sittings[s]?.engagement;
            const e2 = r2.consolidated_sittings[s]?.engagement;
            const f1 = r1.consolidated_sittings[s]?.dnf;
            const f2 = r2.consolidated_sittings[s]?.dnf;
            let val = null, txt = '—', cMode = cmpMode;
            if (cmpMode === 'eng_delta' && e1 != null && e2 != null) { val = e2 - e1; txt = `${val >= 0 ? '+' : ''}${val.toFixed(1)}`; }
            else if (cmpMode === 'dnf_delta' && f1 != null && f2 != null) { val = f2 - f1; txt = `${val >= 0 ? '+' : ''}${val.toFixed(1)}`; }
            else if (cmpMode === 'd2_eng' && e2 != null) { val = e2; txt = `${e2.toFixed(1)}/10`; cMode = 'engagement'; }
            else if (cmpMode === 'd1_eng' && e1 != null) { val = e1; txt = `${e1.toFixed(1)}/10`; cMode = 'engagement'; }
            const c = heatColor(val, cMode);
            return `<td><div class="hm-cell" style="background:${c.bg};color:${c.fg}">${txt}</div></td>`;
          })
          .join('');
        return `<tr><td class="hm-name"><a href="${BASE_PATH}/reviewers/${r2.id}.html?view=compare">${escapeHtml(r2.name)}</a></td>${cells}</tr>`;
      })
      .join('');
    wrap.innerHTML = `
      <table class="heatmap-table">
        <thead><tr><th>Reviewer</th><th>Sitting 1</th><th>Sitting 2</th><th>Sitting 3</th><th>Sitting 4</th><th>Sitting 5</th><th>Sitting 6</th></tr></thead>
        <tbody>${rows}</tbody>
      </table>
      ${buildCompareSvg(d1.reviewers, d2.reviewers)}`;
  }
  renderCmpHeatmap();
  document.querySelectorAll('#cmp-hm-toggle .filter-pill').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('#cmp-hm-toggle .filter-pill').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      cmpMode = btn.dataset.mode;
      renderCmpHeatmap();
    });
  });

  wireModeSwitcher(bundle);
  wireGlobalShellHandlers();
}

function renderDraftPortal(bundle, draftKey) {
  const isV3 = bundle.version === 3;
  const data = isV3 ? bundle.drafts[draftKey] : bundle;
  const m = data.meta;
  const state = getChecklistState();
  const trackMeta = data.tracks_meta || [
    { id: 'track-a-diverse', label: 'Track A · Diverse 7-Model Fleet', short_label: 'Track A' },
    { id: 'track-b-hydrogen', label: 'Track B · AGY Gemini Hydrogen (Med)', short_label: 'Hydrogen' },
    { id: 'track-c-deepseek-flash', label: 'Track C · OpenCode DeepSeek V4.1 Flash', short_label: 'DS-Flash' },
  ];
  const sitLabels = data.sitting_labels || ['S1 (1–5)', 'S2 (6–10)', 'S3 (11–15)', 'S4 (16–20)', 'S5 (21–25)', 'S6 (26–30)'];
  const viewQ = isV3 ? `?view=${encodeURIComponent(draftKey)}` : '';

  const reviewerCards = data.reviewers
    .map((r) => {
      const catClass = r.category === 'core_icp' ? 'badge-icp' : 'badge-skeptic';
      const miniHtml = trackMeta
        .map((tm) => `<span class="track-mini">${escapeHtml(tm.short_label.replace(/^Track \w+\s*\(|\)$/g, ''))}: ${r.tracks[tm.id].star_rating.toFixed(1)}★</span>`)
        .join('');
      return `
        <a class="reviewer-card" href="${BASE_PATH}/reviewers/${r.id}.html${viewQ}">
          <div class="rc-top">
            <div class="rc-avatar" style="background:${r.accent}">${escapeHtml(r.initials)}</div>
            <div>
              <div class="rc-name">${escapeHtml(r.name)}</div>
              <div class="rc-role">${escapeHtml(r.short_role)}</div>
            </div>
          </div>
          <div class="rc-badges">
            <span class="badge ${catClass}">${escapeHtml(r.category_label)}</span>
            <span class="badge badge-star">${r.star_mean.toFixed(2)} / 5.0 ★</span>
            <span class="badge badge-model">${escapeHtml(r.agreement_label)} (±${r.star_spread.toFixed(1)})</span>
            ${r.reads_pdf_extract ? '<span class="badge badge-pdf">KDP PDF</span>' : ''}
          </div>
          <div class="track-score-row">${miniHtml}</div>
          <p class="rc-headline">“${escapeHtml(r.headline)}”</p>
          <div class="rc-footer">
            <span>3-Way Consensus + All 3 Models</span>
            <span>Open Persona →</span>
          </div>
        </a>`;
    })
    .join('');

  const kdpItemsHtml = data.kdp_checklist
    .map((item) => {
      const isChecked = Boolean(state[item.id]);
      return `
        <label class="kdp-item ${isChecked ? 'checked' : ''}">
          <input type="checkbox" class="triage-check kdp-box" data-id="${item.id}" ${isChecked ? 'checked' : ''} />
          <span>${inlineMd(item.text)}</span>
        </label>`;
    })
    .join('');

  const edConsensus = data.triage.editorial.filter((x) => x.tier !== '1/3');
  const edOutliers = data.triage.editorial.filter((x) => x.tier === '1/3');

  document.title = `${m.label || '3-Track Portal'} — ${m.title}`;
  document.getElementById('app').innerHTML = `
    <div class="app-shell">
      ${isV3 ? buildSidebarV3(bundle, 'portal', draftKey) : ''}
      <main class="main-content">
        ${isV3 ? buildModeBar(draftKey) : ''}

        <header class="hero">
          <span class="kicker">${escapeHtml(m.subtitle || 'Private 3-Track Consensus Portal')}</span>
          <h1><em>${escapeHtml(m.title)}</em> — ${escapeHtml(m.label || '3-Model Consensus Dossier')}</h1>
          <p class="hero-lead">
            All 7 blind reader personas read the full ${m.word_count.toLocaleString()}-word (${m.chapters}-chapter, ${escapeHtml(m.trim)} / ${m.pdf_pages}p) manuscript across <strong>3 independent AI model tracks (21 reads / 126 sittings)</strong>.
          </p>

          <div class="kpi-grid">
            <div class="kpi-card">
              <div class="kpi-label">Core ICP Mean (15 Reads)</div>
              <div class="kpi-value">${m.icp_mean.toFixed(2)}★</div>
              <div class="kpi-sub">5 target personas × 3 tracks</div>
            </div>
            <div class="kpi-card">
              <div class="kpi-label">Overall Mean (21 Reads)</div>
              <div class="kpi-value">${m.overall_mean.toFixed(2)}★</div>
              <div class="kpi-sub">Skeptics (6 reads): ${m.skeptic_mean.toFixed(2)}★</div>
            </div>
            <div class="kpi-card">
              <div class="kpi-label">Inter-Model Agreement</div>
              <div class="kpi-value" style="color:var(--sage)">${m.tight_count ?? 6} / 7 Tight</div>
              <div class="kpi-sub">Within 0.5★ across 3 models</div>
            </div>
            <div class="kpi-card">
              <div class="kpi-label">Draft Spec</div>
              <div class="kpi-value" style="color:var(--sage);font-size:1.35rem">${m.chapters} Ch · ${escapeHtml(m.trim)}</div>
              <div class="kpi-sub">${m.word_count.toLocaleString()} words · ${m.pdf_pages} pages</div>
            </div>
          </div>

          <div class="track-strip">
            ${trackMeta.map((tm) => `<div class="track-chip"><span>${escapeHtml(tm.label)}</span><strong>${m.track_means[tm.id].toFixed(2)}★</strong></div>`).join('')}
          </div>

          <div class="verdict-banner" style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:0.75rem">
            <div><strong>Launch-Readiness Verdict:</strong> ${escapeHtml(m.verdict)}</div>
            ${isV3 && draftKey === 'draft2' && bundle.comparison?.editing_packages ? `<button class="btn-accent" id="btn-d2-open-budget" type="button">Open 2h / 4h / 6h Edit Planner</button>` : ''}
          </div>
        </header>

        <section class="section-block" id="reviewers">
          <div class="section-header">
            <h2>7 ARC Reviewer Personas (Consolidated 3-Model Scores)</h2>
            <span class="section-sub">Click any persona to inspect their 3-way consensus and switch between all 3 model reads</span>
          </div>
          <div class="reviewer-grid">${reviewerCards}</div>
        </section>

        <section class="section-block" id="objective">
          <div class="section-header">
            <h2>Tier 1 — Machine-Verified Objective Defects</h2>
            <span class="section-sub">Verified verbatim in manuscript/PDF · Checkmarks save locally</span>
          </div>
          <div class="triage-list" id="objective-list"></div>
        </section>

        <section class="section-block" id="editorial">
          <div class="section-header">
            <h2>Tier 2 — Consensus-Ranked Editorial Opinions (3/3 → 2/3 → 1/3)</h2>
            <span class="section-sub">Unanimous 3/3 signals surfaced first; single-model outliers tucked below</span>
          </div>
          <div class="controls-bar">
            <div class="pill-group" id="ed-filters">
              <button class="filter-pill active" data-filter="ALL" type="button">All Consensus (${edConsensus.length})</button>
              <button class="filter-pill" data-filter="3/3" type="button">3/3 Unanimous (${edConsensus.filter((x) => x.tier === '3/3').length})</button>
              <button class="filter-pill" data-filter="2/3" type="button">2/3 Majority (${edConsensus.filter((x) => x.tier === '2/3').length})</button>
              <button class="filter-pill" data-filter="OPEN" type="button">Unchecked Only</button>
            </div>
            <input class="search-input" id="ed-search" type="search" placeholder="Search chapter or topic…" />
          </div>
          <div class="triage-list" id="editorial-list"></div>
          ${
            edOutliers.length
              ? `
          <details class="outlier-drawer">
            <summary>
              <span>1/3 Single-Model Outliers &amp; Author-Preference Notes (${edOutliers.length})</span>
              <span>Expand ▾</span>
            </summary>
            <div class="outlier-drawer-body">
              ${edOutliers
                .map(
                  (item) => `
                <div class="triage-item" style="grid-template-columns:1fr">
                  <div>
                    <div class="triage-head">
                      <span class="agree-pill agree-1">1/3 Outlier</span>
                      <span class="triage-title">${inlineMd(item.location)}</span>
                    </div>
                    <div class="triage-evidence">${inlineMd(item.evidence)}</div>
                    <div class="triage-rec">${inlineMd(item.recommendation)}</div>
                  </div>
                </div>`
                )
                .join('')}
            </div>
          </details>`
              : ''
          }
        </section>

        <section class="section-block" id="heatmap">
          <div class="section-header">
            <h2>21-Read Sitting-by-Sitting Pacing &amp; Emotional Heatmap</h2>
            <div style="display:flex;flex-wrap:wrap;gap:0.5rem;align-items:center">
              <div class="pill-group" id="hm-track-toggle">
                <button class="filter-pill active" data-track="ALL" type="button">21-Read Mean</button>
                ${trackMeta.map((tm) => `<button class="filter-pill" data-track="${tm.id}" type="button">${escapeHtml(tm.short_label.replace(/^Track \w+\s*\(|\)$/g, ''))}</button>`).join('')}
              </div>
              <div class="pill-group" id="heatmap-toggle">
                <button class="filter-pill active" data-mode="engagement" type="button">Engagement</button>
                <button class="filter-pill" data-mode="dnf" type="button">DNF-Risk</button>
              </div>
            </div>
          </div>
          <div class="heatmap-wrap" id="heatmap-wrap"></div>
        </section>

        <section class="section-block" id="launch">
          <div class="section-header">
            <h2>Marketing, Positioning &amp; KDP Pre-Upload Kit</h2>
            <span class="section-sub">Interactive KDP checklist + validated pitch &amp; comps</span>
          </div>
          <div class="kdp-list">${kdpItemsHtml}</div>
          <div class="prose-card md-body">${renderMarkdown(data.sections.marketing_md)}</div>
        </section>
      </main>
    </div>`;

  function renderObjective() {
    const st = getChecklistState();
    const el = document.getElementById('objective-list');
    if (!data.triage.objective.length) {
      el.innerHTML = `<div class="prose-card" style="color:var(--sage);font-weight:600">Zero objective defects flagged in this draft.</div>`;
      return;
    }
    el.innerHTML = data.triage.objective
      .map((item) => {
        const isChecked = Boolean(st[item.id]);
        return `
          <div class="triage-item ${isChecked ? 'checked' : ''}">
            <input type="checkbox" class="triage-check obj-box" data-id="${escapeHtml(item.id)}" ${isChecked ? 'checked' : ''} />
            <div>
              <div class="triage-head">
                <span class="agree-pill agree-obj">${escapeHtml(item.id)} · Verified</span>
                <span class="agree-pill ${agreeBadgeClass(item.consensus)}">${escapeHtml(item.consensus)}</span>
                <span class="triage-title">${inlineMd(item.location)}</span>
              </div>
              <div class="triage-evidence">${inlineMd(item.evidence)}</div>
              <div class="triage-rec"><strong>Recommended Edit:</strong> ${inlineMd(item.recommendation)}</div>
            </div>
          </div>`;
      })
      .join('');
    el.querySelectorAll('.obj-box').forEach((cb) => {
      cb.addEventListener('change', (e) => {
        setChecklistItem(e.target.dataset.id, e.target.checked);
        e.target.closest('.triage-item').classList.toggle('checked', e.target.checked);
        updateProgressBadge(isV3 ? bundle.drafts.draft2 : data);
      });
    });
  }
  renderObjective();

  let edFilter = 'ALL';
  let edSearch = '';
  function renderEditorial() {
    const st = getChecklistState();
    const q = edSearch.trim().toLowerCase();
    const list = edConsensus.filter((item) => {
      if (edFilter === 'OPEN' && st[item.id]) return false;
      if (['3/3', '2/3'].includes(edFilter) && item.tier !== edFilter) return false;
      if (q && !`${item.id} ${item.location} ${item.evidence} ${item.recommendation}`.toLowerCase().includes(q)) return false;
      return true;
    });
    const el = document.getElementById('editorial-list');
    if (!list.length) {
      el.innerHTML = `<div class="prose-card" style="text-align:center;color:var(--ink-muted)">No consensus items match this filter.</div>`;
      return;
    }
    el.innerHTML = list
      .map((item) => {
        const isChecked = Boolean(st[item.id]);
        return `
          <div class="triage-item ${isChecked ? 'checked' : ''}">
            <input type="checkbox" class="triage-check ed-box" data-id="${escapeHtml(item.id)}" ${isChecked ? 'checked' : ''} />
            <div>
              <div class="triage-head">
                <span class="agree-pill ${agreeBadgeClass(item.tier)}">${escapeHtml(item.consensus)}</span>
                <span class="triage-title">${inlineMd(item.location)}</span>
              </div>
              <div class="triage-evidence">${inlineMd(item.evidence)}</div>
              <div class="triage-rec">${inlineMd(item.recommendation)}</div>
            </div>
          </div>`;
      })
      .join('');
    el.querySelectorAll('.ed-box').forEach((cb) => {
      cb.addEventListener('change', (e) => {
        setChecklistItem(e.target.dataset.id, e.target.checked);
        e.target.closest('.triage-item').classList.toggle('checked', e.target.checked);
        updateProgressBadge(isV3 ? bundle.drafts.draft2 : data);
        if (edFilter === 'OPEN') renderEditorial();
      });
    });
  }
  renderEditorial();

  document.querySelectorAll('#ed-filters .filter-pill').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('#ed-filters .filter-pill').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      edFilter = btn.dataset.filter;
      renderEditorial();
    });
  });
  document.getElementById('ed-search').addEventListener('input', (e) => { edSearch = e.target.value; renderEditorial(); });
  document.querySelectorAll('.kdp-box').forEach((cb) => {
    cb.addEventListener('change', (e) => {
      setChecklistItem(e.target.dataset.id, e.target.checked);
      e.target.closest('.kdp-item').classList.toggle('checked', e.target.checked);
      updateProgressBadge(isV3 ? bundle.drafts.draft2 : data);
    });
  });

  let hmMode = 'engagement';
  let hmTrack = 'ALL';
  function renderHeatmap() {
    const wrap = document.getElementById('heatmap-wrap');
    const means = [0, 1, 2, 3, 4, 5].map((idx) => {
      const vals = data.reviewers
        .map((r) => (hmTrack === 'ALL' ? r.consolidated_sittings[idx]?.[hmMode] : r.tracks[hmTrack]?.sittings[idx]?.[hmMode]))
        .filter((v) => v != null);
      return vals.reduce((a, b) => a + b, 0) / vals.length;
    });
    const rows = data.reviewers
      .map((r) => {
        const cells = [0, 1, 2, 3, 4, 5]
          .map((idx) => {
            const val = hmTrack === 'ALL' ? r.consolidated_sittings[idx]?.[hmMode] : r.tracks[hmTrack]?.sittings[idx]?.[hmMode];
            const c = heatColor(val, hmMode);
            return `<td><div class="hm-cell" style="background:${c.bg};color:${c.fg}">${val != null ? `${Number(val).toFixed(hmTrack === 'ALL' ? 1 : 0)}/10` : '—'}</div></td>`;
          })
          .join('');
        return `<tr><td class="hm-name"><a href="${BASE_PATH}/reviewers/${r.id}.html${viewQ}">${escapeHtml(r.name)}</a></td>${cells}</tr>`;
      })
      .join('');
    wrap.innerHTML = `
      <table class="heatmap-table">
        <thead><tr><th>Reviewer</th>${sitLabels.map((l) => `<th>${escapeHtml(l)}</th>`).join('')}</tr></thead>
        <tbody>
          ${rows}
          <tr class="hm-mean-row"><td>Panel Mean (${hmMode === 'engagement' ? 'Engagement' : 'DNF-Risk'})</td>${means.map((v) => `<td style="text-align:center">${v.toFixed(2)}</td>`).join('')}</tr>
        </tbody>
      </table>
      ${buildHeatmapSvg(data.reviewers, hmTrack, sitLabels)}`;
  }
  renderHeatmap();

  document.querySelectorAll('#heatmap-toggle .filter-pill').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('#heatmap-toggle .filter-pill').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      hmMode = btn.dataset.mode;
      renderHeatmap();
    });
  });
  document.querySelectorAll('#hm-track-toggle .filter-pill').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('#hm-track-toggle .filter-pill').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      hmTrack = btn.dataset.track;
      renderHeatmap();
    });
  });

  if (isV3 && draftKey === 'draft2' && bundle.comparison?.editing_packages) {
    document.getElementById('btn-d2-open-budget')?.addEventListener('click', () => openEditingBudgetModal(bundle.comparison.editing_packages, '2h'));
  }
  if (isV3) wireModeSwitcher(bundle);
  wireGlobalShellHandlers();
}

function renderCompareReviewer(bundle, reviewerId) {
  const d1 = bundle.drafts.draft1;
  const d2 = bundle.drafts.draft2;
  const idx = d2.reviewers.findIndex((r) => r.id === reviewerId);
  const r2 = d2.reviewers[idx];
  const r1 = d1.reviewers[idx];
  if (!r2 || !r1) { document.getElementById('app').innerHTML = '<div style="padding:2rem">Reviewer not found.</div>'; return; }

  const prev = idx > 0 ? d2.reviewers[idx - 1] : null;
  const next = idx < d2.reviewers.length - 1 ? d2.reviewers[idx + 1] : null;
  const pd = bundle.comparison.reviewers[reviewerId] || {};
  const delta = r2.star_mean - r1.star_mean;
  const catClass = r2.category === 'core_icp' ? 'badge-icp' : 'badge-skeptic';

  const sittingRows = [0, 1, 2, 3, 4, 5]
    .map((s) => {
      const e1 = r1.consolidated_sittings[s]?.engagement ?? 0;
      const e2 = r2.consolidated_sittings[s]?.engagement ?? 0;
      const f1 = r1.consolidated_sittings[s]?.dnf ?? 0;
      const f2 = r2.consolidated_sittings[s]?.dnf ?? 0;
      return `
        <tr>
          <td><strong>Sitting ${s + 1}</strong></td>
          <td>${e1.toFixed(1)} → <strong>${e2.toFixed(1)}</strong> ${fmtDelta(e2 - e1, '')}</td>
          <td>${f1.toFixed(1)} → <strong>${f2.toFixed(1)}</strong> ${fmtDelta(f2 - f1, '', true)}</td>
        </tr>`;
    })
    .join('');

  const renderIssueList = (items, badgeText, badgeCls) =>
    items && items.length
      ? items
          .map(
            (it) => `
          <div class="triage-item" style="grid-template-columns:1fr">
            <div>
              <div class="triage-head">
                <span class="agree-pill ${badgeCls}">${badgeText}</span>
                <span class="triage-title">${inlineMd(it.issue || it.title || '')}</span>
              </div>
              <div class="triage-evidence">${inlineMd(it.d2_outcome || it.detail || '')}</div>
              ${it.diff_link ? `<div class="triage-rec"><strong>Linked Revision:</strong> ${inlineMd(it.diff_link)}</div>` : ''}
            </div>
          </div>`
          )
          .join('')
      : `<div class="prose-card" style="color:var(--ink-muted)">None in this category.</div>`;

  document.title = `${r2.name} (${r1.star_mean.toFixed(2)}★ → ${r2.star_mean.toFixed(2)}★) — Hedged v3 Portal`;
  document.getElementById('app').innerHTML = `
    <div class="app-shell">
      ${buildSidebarV3(bundle, r2.id, 'compare')}
      <main class="main-content">
        ${buildModeBar('compare')}

        <div style="margin-bottom:1rem;font-size:0.85rem">
          <a href="${BASE_PATH}/index.html?view=compare">← Back to Before vs. After Dashboard</a>
        </div>

        <header class="hero">
          <div style="display:flex;align-items:center;gap:1rem;margin-bottom:0.85rem;flex-wrap:wrap">
            <div class="rc-avatar" style="width:60px;height:60px;font-size:1.45rem;background:${r2.accent}">${escapeHtml(r2.initials)}</div>
            <div>
              <h1 style="margin:0 0 0.25rem;font-size:2rem">${escapeHtml(r2.name)} — Before vs. After</h1>
              <div style="color:var(--ink-soft);font-size:0.95rem">${escapeHtml(r2.role)}</div>
            </div>
          </div>
          <div class="rc-badges" style="margin-bottom:0.85rem">
            <span class="badge ${catClass}">${escapeHtml(r2.category_label)}</span>
            <span class="badge badge-star">Draft 1: ${r1.star_mean.toFixed(2)}★ → Final Draft: ${r2.star_mean.toFixed(2)}★</span>
            ${fmtDelta(delta)}
          </div>
          <div class="compare-split-grid" style="margin-bottom:0">
            <div class="track-chip" style="flex-direction:column;align-items:flex-start;gap:0.25rem">
              <span>Original Draft (v2) DNF Verdict</span>
              <strong style="font-size:0.88rem">${escapeHtml(r1.dnf_verdict)}</strong>
            </div>
            <div class="track-chip" style="flex-direction:column;align-items:flex-start;gap:0.25rem">
              <span>Final Draft (v3) DNF Verdict</span>
              <strong style="font-size:0.88rem">${escapeHtml(r2.dnf_verdict)}</strong>
            </div>
          </div>
        </header>

        <section class="section-block">
          <div class="section-header">
            <h2>6-Sitting Trajectory Shift (Original → Final)</h2>
            <span class="section-sub">3-model mean Engagement and DNF-Risk per sitting</span>
          </div>
          <div class="heatmap-wrap">
            <table class="heatmap-table">
              <thead><tr><th>Sitting</th><th>Engagement (D1 → D2)</th><th>DNF-Risk (D1 → D2)</th></tr></thead>
              <tbody>${sittingRows}</tbody>
            </table>
          </div>
        </section>

        <section class="section-block">
          <div class="section-header"><h2>Resolved Draft 1 Issues (${(pd.resolved_issues || []).length})</h2></div>
          <div class="triage-list">${renderIssueList(pd.resolved_issues, 'Resolved', 'status-fixed')}</div>
        </section>

        <section class="section-block">
          <div class="section-header"><h2>Improved / Partially Addressed (${(pd.improved_issues || []).length})</h2></div>
          <div class="triage-list">${renderIssueList(pd.improved_issues, 'Improved', 'status-partial')}</div>
        </section>

        <section class="section-block">
          <div class="section-header"><h2>Persisting Issues (${(pd.persisting_issues || []).length}) &amp; New Friction (${(pd.new_friction || []).length})</h2></div>
          <div class="triage-list" style="margin-bottom:1rem">${renderIssueList(pd.persisting_issues, 'Persisting', 'status-open')}</div>
          <div class="triage-list">${renderIssueList(pd.new_friction, 'New Friction', 'status-new')}</div>
        </section>

        <section class="section-block">
          <div class="section-header"><h2>Full Per-Reader Delta Narrative</h2></div>
          <div class="prose-card md-body">${renderMarkdown(pd.delta_md || pd.summary_md || '')}</div>
        </section>

        <nav class="pager">
          ${prev ? `<a href="${BASE_PATH}/reviewers/${prev.id}.html?view=compare">← ${escapeHtml(prev.name)}</a>` : `<a href="${BASE_PATH}/index.html?view=compare">← Before vs. After</a>`}
          ${next ? `<a href="${BASE_PATH}/reviewers/${next.id}.html?view=compare">${escapeHtml(next.name)} →</a>` : `<a href="${BASE_PATH}/index.html?view=compare">Before vs. After →</a>`}
        </nav>
      </main>
    </div>`;

  wireModeSwitcher(bundle);
  wireGlobalShellHandlers();
}

function renderDraftReviewer(bundle, draftKey, reviewerId) {
  const isV3 = bundle.version === 3;
  const data = isV3 ? bundle.drafts[draftKey] : bundle;
  const idx = data.reviewers.findIndex((r) => r.id === reviewerId);
  const rev = data.reviewers[idx];
  if (!rev) { document.getElementById('app').innerHTML = '<div style="padding:2rem">Reviewer not found.</div>'; return; }

  const trackMeta = data.tracks_meta || [
    { id: 'track-a-diverse', label: 'Track A', short_label: 'Track A' },
    { id: 'track-b-hydrogen', label: 'Track B · Hydrogen', short_label: 'Hydrogen' },
    { id: 'track-c-deepseek-flash', label: 'Track C · DeepSeek Flash', short_label: 'DS-Flash' },
  ];
  const viewQ = isV3 ? `?view=${encodeURIComponent(draftKey)}` : '';
  const prev = idx > 0 ? data.reviewers[idx - 1] : null;
  const next = idx < data.reviewers.length - 1 ? data.reviewers[idx + 1] : null;
  const catClass = rev.category === 'core_icp' ? 'badge-icp' : 'badge-skeptic';
  const c3 = rev.consensus_3way;

  const findings = c3.findings || [];
  const f3 = findings.filter((x) => x.agreement === '3/3');
  const f2 = findings.filter((x) => x.agreement === '2/3');
  const f1 = findings.filter((x) => x.agreement === '1/3');

  function renderFindingCard(f) {
    return `
      <div class="triage-item" style="grid-template-columns:1fr">
        <div>
          <div class="triage-head">
            <span class="agree-pill ${agreeBadgeClass(f.agreement)}">${escapeHtml(f.agreement)}</span>
            ${f.kind === 'objective' ? '<span class="agree-pill agree-obj">Objective</span>' : '<span class="badge badge-model">Editorial</span>'}
            <span class="triage-title">${escapeHtml(f.location || '')}${f.location ? ' — ' : ''}${escapeHtml(f.title || f.topic || '')}</span>
          </div>
          <div class="triage-evidence">${inlineMd(f.evidence || '')}</div>
          ${f.recommendation ? `<div class="triage-rec"><strong>Recommendation:</strong> ${inlineMd(f.recommendation)}</div>` : ''}
        </div>
      </div>`;
  }

  const consensusHtml = `
    <div class="verdict-banner" style="margin-top:0">
      <strong>3-Model Persona Synthesis:</strong> ${inlineMd(c3.executive_summary || c3.verdict_summary || '')}
    </div>
    ${
      (c3.strengths || []).length
        ? `
    <div class="section-header" style="margin-top:1.25rem"><h3>Consensus Strengths</h3></div>
    <div class="triage-list" style="margin-bottom:1.75rem">
      ${c3.strengths
        .map(
          (s) => `
        <div class="triage-item" style="grid-template-columns:1fr">
          <div>
            <div class="triage-head">
              <span class="agree-pill ${agreeBadgeClass(s.agreement)}">${escapeHtml(s.agreement)}</span>
              <span class="triage-title">${escapeHtml(s.title)}</span>
            </div>
            <div class="triage-evidence">${inlineMd(s.evidence)}</div>
            <div style="font-size:0.88rem;color:var(--ink)">${inlineMd(s.summary)}</div>
          </div>
        </div>`
        )
        .join('')}
    </div>`
        : ''
    }
    <div class="section-header"><h3>3/3 Unanimous Findings (${f3.length})</h3></div>
    <div class="triage-list" style="margin-bottom:1.75rem">${f3.length ? f3.map(renderFindingCard).join('') : '<div class="prose-card" style="color:var(--ink-muted)">No unanimous findings.</div>'}</div>
    <div class="section-header"><h3>2/3 Majority Findings (${f2.length})</h3></div>
    <div class="triage-list" style="margin-bottom:1.25rem">${f2.length ? f2.map(renderFindingCard).join('') : '<div class="prose-card" style="color:var(--ink-muted)">No majority findings.</div>'}</div>
    <details class="outlier-drawer">
      <summary><span>1/3 Single-Model Outliers (${f1.length})</span><span>Expand ▾</span></summary>
      <div class="outlier-drawer-body">${f1.map(renderFindingCard).join('')}</div>
    </details>`;

  document.title = `${rev.name} (${rev.star_mean.toFixed(2)}★) — ${data.meta.label || 'Hedged Portal'}`;
  document.getElementById('app').innerHTML = `
    <div class="app-shell">
      ${isV3 ? buildSidebarV3(bundle, rev.id, draftKey) : ''}
      <main class="main-content">
        ${isV3 ? buildModeBar(draftKey) : ''}

        <div style="margin-bottom:1rem;font-size:0.85rem">
          <a href="${BASE_PATH}/index.html${viewQ}">← Back to ${escapeHtml(data.meta.label || 'Portal')}</a>
        </div>

        <header class="hero">
          <div style="display:flex;align-items:center;gap:1rem;margin-bottom:0.85rem;flex-wrap:wrap">
            <div class="rc-avatar" style="width:60px;height:60px;font-size:1.45rem;background:${rev.accent}">${escapeHtml(rev.initials)}</div>
            <div>
              <h1 style="margin:0 0 0.25rem;font-size:2rem">${escapeHtml(rev.name)}</h1>
              <div style="color:var(--ink-soft);font-size:0.95rem">${escapeHtml(rev.role)}</div>
            </div>
          </div>
          <div class="rc-badges" style="margin-bottom:0.85rem">
            <span class="badge ${catClass}">${escapeHtml(rev.category_label)}</span>
            <span class="badge badge-star">Consolidated: ${rev.star_mean.toFixed(2)} / 5.0 ${renderStars(rev.star_mean)}</span>
            <span class="badge badge-model">Agreement: ${escapeHtml(rev.agreement_label)} (±${rev.star_spread.toFixed(1)}★)</span>
            ${rev.reads_pdf_extract ? `<span class="badge badge-pdf">Audited KDP ${escapeHtml(data.meta.trim)} PDF</span>` : ''}
          </div>
          <div class="track-strip" style="margin-bottom:0">
            ${trackMeta
              .map((tm) => {
                const tr = rev.tracks[tm.id];
                return `<div class="track-chip"><span>${escapeHtml(tm.short_label)} · ${escapeHtml(tr.model_family)}</span><strong>${tr.star_rating.toFixed(1)}★</strong></div>`;
              })
              .join('')}
          </div>
        </header>

        <nav class="tab-bar" id="reviewer-tabs">
          <button class="tab-btn active" data-tab="consensus" type="button">3-Model Consensus</button>
          <button class="tab-btn" data-tab="part-a" type="button">Part A: Editorial Stress-Test</button>
          <button class="tab-btn" data-tab="part-b" type="button">Part B: Public ARC Review</button>
          <button class="tab-btn" data-tab="journal" type="button">6-Sitting Reading Journal</button>
          <button class="tab-btn" data-tab="persona" type="button">Persona Portfolio &amp; ICP</button>
        </nav>

        <section class="tab-panel" id="tab-consensus">${consensusHtml}</section>
        <section class="tab-panel" id="tab-part-a" hidden></section>
        <section class="tab-panel" id="tab-part-b" hidden></section>
        <section class="tab-panel" id="tab-journal" hidden></section>
        <section class="tab-panel" id="tab-persona" hidden>
          <div class="prose-card md-body">${renderMarkdown(rev.persona_md)}</div>
        </section>

        <nav class="pager">
          ${prev ? `<a href="${BASE_PATH}/reviewers/${prev.id}.html${viewQ}">← ${escapeHtml(prev.name)} (${prev.star_mean.toFixed(2)}★)</a>` : `<a href="${BASE_PATH}/index.html${viewQ}">← Portal</a>`}
          ${next ? `<a href="${BASE_PATH}/reviewers/${next.id}.html${viewQ}">${escapeHtml(next.name)} (${next.star_mean.toFixed(2)}★) →</a>` : `<a href="${BASE_PATH}/index.html${viewQ}">Portal →</a>`}
        </nav>
      </main>
    </div>`;

  let selectedTrack = trackMeta[0].id;
  function switcherHtml() {
    return `
      <div class="model-switcher">
        ${trackMeta
          .map((tm) => {
            const tr = rev.tracks[tm.id];
            return `<button class="model-switch-btn ${selectedTrack === tm.id ? 'active' : ''}" data-tr="${tm.id}" type="button">${escapeHtml(tm.short_label)} (${tr.star_rating.toFixed(1)}★)</button>`;
          })
          .join('')}
      </div>`;
  }

  function renderTrackPanels() {
    const tr = rev.tracks[selectedTrack];
    const scHtml = tr.scorecard.length
      ? `<div class="scorecard-grid">${tr.scorecard
          .map(
            (s) => `
          <div class="score-row">
            <div class="score-top"><span>${escapeHtml(s.dimension)}</span><span style="color:var(--sage)">${escapeHtml(s.raw)}</span></div>
            <div class="score-track"><div class="score-fill" style="width:${Math.min(100, s.score * 10)}%;background:${rev.accent}"></div></div>
            <div class="score-note">${inlineMd(s.note)}</div>
          </div>`
          )
          .join('')}</div>`
      : '';

    document.getElementById('tab-part-a').innerHTML = `${switcherHtml()}${scHtml}<div class="prose-card md-body">${renderMarkdown(tr.part_a_md)}</div>`;
    document.getElementById('tab-part-b').innerHTML = `
      ${switcherHtml()}
      <div class="goodreads-card">
        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:0.5rem;margin-bottom:0.75rem">
          <div class="gr-stars">${renderStars(tr.star_rating)} <span style="font-size:1rem;color:var(--ink);font-weight:700">${tr.star_display}</span></div>
          <div class="rc-badges">${tr.tags.map((t) => `<span class="badge badge-icp">${escapeHtml(t)}</span>`).join('')}</div>
        </div>
        <div class="md-body">${renderMarkdown(tr.part_b_md)}</div>
      </div>`;

    const sittingsHtml = tr.sittings
      .map(
        (s, sIdx) => `
        <details class="sitting-card" ${sIdx === 0 ? 'open' : ''}>
          <summary>
            <span>Sitting ${s.num} — ${escapeHtml(s.label)}</span>
            <span style="display:flex;gap:0.45rem;font-size:0.78rem">
              <span class="badge badge-icp">Engagement: ${s.engagement ?? '?'}/10</span>
              <span class="badge badge-skeptic">DNF-Risk: ${s.dnf ?? '?'}/10</span>
            </span>
          </summary>
          <div class="sitting-body md-body">${renderMarkdown(s.markdown)}</div>
        </details>`
      )
      .join('');

    document.getElementById('tab-journal').innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:0.5rem;margin-bottom:0.85rem">
        ${switcherHtml()}
        <div style="display:flex;gap:0.45rem">
          <button class="filter-pill" id="expand-all-sittings" type="button">Expand All</button>
          <button class="filter-pill" id="collapse-all-sittings" type="button">Collapse All</button>
        </div>
      </div>
      ${sittingsHtml}`;

    document.querySelectorAll('.model-switch-btn').forEach((btn) => {
      btn.addEventListener('click', () => { selectedTrack = btn.dataset.tr; renderTrackPanels(); });
    });
    document.getElementById('expand-all-sittings')?.addEventListener('click', () => { document.querySelectorAll('.sitting-card').forEach((d) => (d.open = true)); });
    document.getElementById('collapse-all-sittings')?.addEventListener('click', () => { document.querySelectorAll('.sitting-card').forEach((d) => (d.open = false)); });
  }
  renderTrackPanels();

  document.querySelectorAll('#reviewer-tabs .tab-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('#reviewer-tabs .tab-btn').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      const target = btn.dataset.tab;
      document.querySelectorAll('.tab-panel').forEach((p) => { p.hidden = p.id !== `tab-${target}`; });
    });
  });

  if (isV3 && draftKey === 'draft2' && bundle.comparison?.editing_packages) {
    document.getElementById('btn-d2-open-budget')?.addEventListener('click', () => openEditingBudgetModal(bundle.comparison.editing_packages, '2h'));
  }
  if (isV3) wireModeSwitcher(bundle);
  wireGlobalShellHandlers();
}

function wireModeSwitcher(bundle) {
  document.querySelectorAll('#v3-mode-pills .mode-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      const nextView = btn.dataset.view;
      setActiveViewUrl(nextView);
      mountPortal(bundle, nextView);
    });
  });
}

function wireGlobalShellHandlers() {
  document.getElementById('lock-btn')?.addEventListener('click', () => {
    sessionStorage.removeItem(SESSION_KEY);
    location.reload();
  });
  document.getElementById('mobile-menu-btn')?.addEventListener('click', () => {
    document.getElementById('sidebar')?.classList.toggle('open');
  });
}

function renderLockScreen(encObj) {
  document.getElementById('app').innerHTML = `
    <div class="lock-screen">
      <div class="lock-card">
        <div class="lock-emblem">H</div>
        <h1>Private Editorial Portal</h1>
        <p>This pre-publication review workspace is encrypted client-side. Enter your passphrase to unlock.</p>
        <form class="lock-form" id="unlock-form">
          <div class="input-wrap">
            <input class="lock-input" id="pass-input" type="password" autocomplete="current-password" placeholder="Enter passphrase" required autofocus />
            <button class="toggle-vis" id="toggle-vis" type="button">Show</button>
          </div>
          <div class="lock-error" id="lock-error">Incorrect passphrase. Please try again.</div>
          <button class="btn-primary" id="unlock-btn" type="submit">Unlock Portal</button>
        </form>
        <div class="lock-footnote">AES-256-GCM · PBKDF2-SHA256 · Unindexed &amp; Private</div>
      </div>
    </div>`;

  const passInput = document.getElementById('pass-input');
  const errEl = document.getElementById('lock-error');
  const submitBtn = document.getElementById('unlock-btn');
  document.getElementById('toggle-vis').addEventListener('click', (e) => {
    const isPw = passInput.type === 'password';
    passInput.type = isPw ? 'text' : 'password';
    e.target.textContent = isPw ? 'Hide' : 'Show';
  });
  document.getElementById('unlock-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    errEl.classList.remove('visible');
    submitBtn.disabled = true;
    submitBtn.textContent = 'Decrypting…';
    try {
      const pass = passInput.value.trim();
      const data = await decryptBundle(encObj, pass);
      sessionStorage.setItem(SESSION_KEY, pass);
      mountPortal(data);
    } catch {
      errEl.classList.add('visible');
      submitBtn.disabled = false;
      submitBtn.textContent = 'Unlock Portal';
      passInput.select();
    }
  });
}

function mountPortal(data, forcedView) {
  const isV3 = data.version === 3;
  const view = forcedView || getActiveView(isV3);
  if (PAGE_TYPE === 'reviewer') {
    if (isV3 && view === 'compare') renderCompareReviewer(data, REVIEWER_ID);
    else renderDraftReviewer(data, isV3 ? view : 'draft1', REVIEWER_ID);
  } else {
    if (isV3 && view === 'compare') renderComparePortal(data);
    else renderDraftPortal(data, isV3 ? view : 'draft1');
  }
}

async function boot() {
  try {
    const res = await fetch(`${BASE_PATH}/data/portal.enc.json`, { cache: 'no-store' });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const encObj = await res.json();
    const saved = sessionStorage.getItem(SESSION_KEY);
    if (saved) {
      try { mountPortal(await decryptBundle(encObj, saved)); return; } catch { sessionStorage.removeItem(SESSION_KEY); }
    }
    renderLockScreen(encObj);
  } catch (err) {
    document.getElementById('app').innerHTML = `<div class="lock-screen"><div class="lock-card"><h1>Unable to Load Portal</h1><p>${escapeHtml(err.message)}</p></div></div>`;
  }
}

boot();
