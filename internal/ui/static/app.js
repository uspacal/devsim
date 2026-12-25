(function () {
  const simMode = Boolean(window.__IAMSIM_SIM_MODE__);
  const relayURL = window.__IAMSIM_RELAY_URL__ || 'http://localhost:8081';

  const state = {
    activeTab: simMode ? 'mailboxes' : 'identity',
    tenants: [],
    clients: [],
    scenarios: [],
    activeScenario: null,
    dir: { tenantId: '', users: [], roles: [], groups: [], policies: [] },
    mail: {
      mailboxes: [],
      selectedMailbox: 'alice@example.com',
      folder: 'inbox',
      messages: [],
      selectedMessageId: null,
      viewMode: 'html'
    },
    portalTickets: []
  };

  // --- Utilities ---

  function showToast(msg) {
    const el = document.getElementById('toast');
    el.textContent = msg;
    el.style.display = 'block';
    clearTimeout(window.__toastTimer);
    window.__toastTimer = setTimeout(() => { el.style.display = 'none'; }, 3400);
  }

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function initials(name, fallback) {
    const src = String(name || fallback || '?').trim();
    const parts = src.split(/\s+/).filter(Boolean);
    if (parts.length >= 2) return (parts[0][0] + parts[parts.length - 1][0]).toUpperCase();
    return src.slice(0, 2).toUpperCase();
  }

  function shortTime(iso) {
    if (!iso) return '';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return '';
    return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  }

  function randomHex(byteLen) {
    const arr = new Uint8Array(byteLen);
    crypto.getRandomValues(arr);
    return Array.from(arr, b => b.toString(16).padStart(2, '0')).join('');
  }

  function genId(prefix) {
    return prefix + randomHex(16);
  }

  function parseList(raw) {
    return String(raw || '').split(/[\n,]+/).map(s => s.trim()).filter(Boolean);
  }

  function parseLines(raw) {
    return String(raw || '').split(/\n+/).map(s => s.trim()).filter(Boolean);
  }

  function parseJSONField(raw, label, expectArray) {
    const trimmed = String(raw || '').trim();
    if (!trimmed) return expectArray ? [] : {};
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch (e) {
      throw new Error(`${label} must be valid JSON: ${e.message}`);
    }
    if (expectArray) {
      if (!Array.isArray(parsed)) throw new Error(`${label} must be a JSON array`);
    } else if (parsed === null || Array.isArray(parsed) || typeof parsed !== 'object') {
      throw new Error(`${label} must be a JSON object`);
    }
    return parsed;
  }

  async function api(path, opts = {}) {
    const res = await fetch(path, {
      headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
      ...opts
    });
    const text = await res.text();
    let data = {};
    try { data = text ? JSON.parse(text) : {}; } catch { data = { raw: text }; }
    if (!res.ok) {
      throw new Error(data.error_description || data.error || ('HTTP ' + res.status));
    }
    return data;
  }

  function getLastTokens() {
    try { return JSON.parse(sessionStorage.getItem('iamsim_last_tokens') || 'null'); }
    catch { return null; }
  }

  async function sha256Base64Url(str) {
    const enc = new TextEncoder().encode(str);
    const hash = await crypto.subtle.digest('SHA-256', enc);
    const bytes = new Uint8Array(hash);
    let bin = '';
    bytes.forEach(b => bin += String.fromCharCode(b));
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  async function launchPKCE(tenantHint) {
    const clientSel = document.getElementById('oauth-client-select');
    const clientId = (clientSel && clientSel.value) || 'ticketsys-web';
    const scopeInput = document.getElementById('oauth-scope-input');
    const scope = (scopeInput && scopeInput.value.trim()) || 'openid profile email';
    const verifier = randomHex(32);
    const challenge = await sha256Base64Url(verifier);
    const st = randomHex(12);
    const nonce = randomHex(12);

    sessionStorage.setItem('iamsim_pkce_verifier', verifier);
    sessionStorage.setItem('iamsim_pkce_state', st);
    sessionStorage.setItem('iamsim_pkce_client', clientId);

    const params = new URLSearchParams({
      response_type: 'code',
      client_id: clientId,
      redirect_uri: window.location.origin + '/ui/callback',
      scope,
      state: st,
      nonce,
      code_challenge: challenge,
      code_challenge_method: 'S256'
    });
    if (tenantHint) params.set('tenant_hint', tenantHint);
    window.location.href = '/oauth/authorize?' + params.toString();
  }

  // --- Navigation & Developer Inspector Drawer ---

  function switchTab(name) {
    state.activeTab = name;
    document.querySelectorAll('.nav-tab').forEach(b => b.classList.toggle('active', b.dataset.tab === name));
    document.querySelectorAll('.panel').forEach(p => p.classList.toggle('active', p.id === 'tab-' + name));
    if (name === 'mailboxes' && simMode) refreshMail();
    if (name === 'portal' && simMode) refreshPortal();
    if (name === 'identity') renderDirectory();
  }

  document.querySelectorAll('.nav-tab').forEach(btn => {
    btn.addEventListener('click', () => switchTab(btn.dataset.tab));
  });

  const inspectorDrawer = document.getElementById('inspector-drawer');
  const inspectorBackdrop = document.getElementById('inspector-backdrop');

  function openInspector(dtab) {
    inspectorDrawer.classList.add('open');
    inspectorBackdrop.classList.add('open');
    if (dtab) switchDrawerTab(dtab);
  }

  function closeInspector() {
    inspectorDrawer.classList.remove('open');
    inspectorBackdrop.classList.remove('open');
  }

  function switchDrawerTab(name) {
    document.querySelectorAll('.drawer-tab').forEach(b => b.classList.toggle('active', b.dataset.dtab === name));
    document.querySelectorAll('.drawer-pane').forEach(p => p.classList.toggle('active', p.id === 'dtab-' + name));
    if (name === 'audit') loadAudit();
    if (name === 'tokens') {
      const saved = getLastTokens();
      const input = document.getElementById('inspect-token-input');
      if (saved && saved.access_token && !input.value.trim()) {
        input.value = saved.access_token;
        inspectToken();
      }
    }
  }

  document.getElementById('btn-open-inspector').addEventListener('click', () => openInspector());
  document.getElementById('btn-close-inspector').addEventListener('click', closeInspector);
  inspectorBackdrop.addEventListener('click', closeInspector);
  document.addEventListener('keydown', e => {
    if (e.key === 'Escape' && inspectorDrawer.classList.contains('open')) closeInspector();
  });
  document.querySelectorAll('.drawer-tab').forEach(btn => {
    btn.addEventListener('click', () => switchDrawerTab(btn.dataset.dtab));
  });

  // --- Relay Status Indicator ---

  async function checkRelayStatus() {
    if (!simMode) return;
    const pill = document.getElementById('relay-status-pill');
    const label = document.getElementById('relay-status-text');
    if (!pill || !label) return;
    try {
      const st = await api('/sim/relay/status');
      const shortHost = (st.url || relayURL).replace(/^https?:\/\//, '');
      pill.classList.toggle('online', Boolean(st.reachable));
      pill.classList.toggle('offline', !st.reachable);
      label.textContent = st.reachable ? `Relay ${shortHost} Connected` : `Relay ${shortHost} Offline`;
      pill.title = st.reachable
        ? `Relay reachable at ${st.url} (HTTP ${st.status_code}). Click to re-check.`
        : `Relay not reachable at ${st.url}: ${st.error || 'offline'}. Click to re-check.`;
    } catch {
      pill.classList.remove('online');
      pill.classList.add('offline');
      label.textContent = 'Relay Offline';
    }
  }

  const relayStatusBtn = document.getElementById('relay-status-pill');
  if (relayStatusBtn) relayStatusBtn.addEventListener('click', checkRelayStatus);

  // --- Tab 1: Mailboxes ---

  async function refreshMail(quiet) {
    if (!simMode) return;
    try {
      const mbResp = await api('/sim/mail/mailboxes');
      state.mail.mailboxes = mbResp.mailboxes || [];

      if (!state.mail.mailboxes.some(m => m.address === state.mail.selectedMailbox)) {
        const firstCustomer = state.mail.mailboxes.find(m => m.kind === 'customer') || state.mail.mailboxes[0];
        state.mail.selectedMailbox = firstCustomer ? firstCustomer.address : '';
      }

      const totalUnread = state.mail.mailboxes.reduce((sum, m) => sum + (m.unread_count || 0), 0);
      const navBadge = document.getElementById('nav-unread-badge');
      if (navBadge) {
        navBadge.textContent = String(totalUnread);
        navBadge.style.display = totalUnread > 0 ? 'inline-flex' : 'none';
      }

      renderMailboxRail();
      renderPortalCustomerSelect();

      if (state.mail.selectedMailbox) {
        const msgResp = await api(
          `/sim/mail/messages?mailbox=${encodeURIComponent(state.mail.selectedMailbox)}&folder=${encodeURIComponent(state.mail.folder)}`
        );
        state.mail.messages = msgResp.messages || [];
      } else {
        state.mail.messages = [];
      }

      renderMailList();
      renderMailReader();
    } catch (e) {
      if (!quiet) showToast('Mail refresh failed: ' + e.message);
    }
  }

  function renderMailboxRail() {
    const customers = state.mail.mailboxes.filter(m => m.kind === 'customer');
    const support = state.mail.mailboxes.filter(m => m.kind === 'support');

    const renderGroup = list => list.map(mb => `
      <div class="mailbox-item ${mb.address === state.mail.selectedMailbox ? 'active' : ''}" data-select-mailbox="${esc(mb.address)}">
        <span class="avatar ${mb.kind === 'support' ? 'support' : ''}" style="width:28px;height:28px;font-size:11px;">${esc(initials(mb.name, mb.address))}</span>
        <div class="mailbox-meta">
          <div class="mailbox-name">${esc(mb.name)}</div>
          <div class="mailbox-addr">${esc(mb.address)}</div>
        </div>
        ${mb.unread_count > 0 ? `<span class="badge count">${mb.unread_count}</span>` : ''}
        <button type="button" class="mailbox-del" data-del-mailbox="${esc(mb.address)}" title="Remove mailbox">✕</button>
      </div>
    `).join('') || '<div class="muted small" style="padding:4px 8px;">None</div>';

    document.getElementById('rail-customers').innerHTML = renderGroup(customers);
    document.getElementById('rail-support').innerHTML = renderGroup(support);

    document.querySelectorAll('[data-select-mailbox]').forEach(el => {
      el.addEventListener('click', e => {
        if (e.target.closest('[data-del-mailbox]')) return;
        state.mail.selectedMailbox = el.dataset.selectMailbox;
        state.mail.selectedMessageId = null;
        refreshMail();
      });
    });

    document.querySelectorAll('[data-del-mailbox]').forEach(btn => {
      btn.addEventListener('click', async e => {
        e.stopPropagation();
        const addr = btn.dataset.delMailbox;
        if (!confirm(`Remove simulated mailbox "${addr}" and its messages?`)) return;
        try {
          await api(`/sim/mail/mailboxes/${encodeURIComponent(addr)}`, { method: 'DELETE' });
          showToast('Removed mailbox ' + addr);
          refreshMail();
        } catch (err) { showToast(err.message); }
      });
    });
  }

  function renderMailList() {
    const mb = state.mail.mailboxes.find(m => m.address === state.mail.selectedMailbox);
    document.getElementById('mail-current-name').textContent = mb ? mb.name : 'No Mailbox Selected';
    document.getElementById('mail-current-addr').textContent = mb ? mb.address : '';
    document.getElementById('mail-count-label').textContent =
      state.mail.messages.length === 1 ? '1 message' : `${state.mail.messages.length} messages`;

    document.querySelectorAll('.folder-btn').forEach(b => {
      b.classList.toggle('active', b.dataset.folder === state.mail.folder);
    });

    const listEl = document.getElementById('mail-list');
    if (!state.mail.messages.length) {
      listEl.innerHTML = `
        <div class="empty-state">
          <strong style="color:var(--text);">No emails in ${esc(state.mail.folder)}</strong>
          <span class="small">${state.mail.folder === 'inbox'
            ? 'Submit a ticket in Customer Portal or wait for Relay to send an email.'
            : 'Compose or reply to an email to see sent messages here.'}</span>
        </div>`;
      return;
    }

    listEl.innerHTML = state.mail.messages.map(m => {
      const counterpart = state.mail.folder === 'sent'
        ? (m.to && m.to.length ? (m.to[0].name || m.to[0].address) : 'Recipient')
        : (m.from.name || m.from.address);
      const preview = (m.text_body || '').replace(/\s+/g, ' ').trim() || (m.html_body ? '(HTML email)' : '(Empty message)');
      const active = m.id === state.mail.selectedMessageId;
      const unread = !m.read && state.mail.folder === 'inbox';
      let deliveryBadge = '';
      if (m.delivery) {
        deliveryBadge = m.delivery.ok
          ? `<span class="badge allow">Relay ${m.delivery.status_code || 200}</span>`
          : `<span class="badge deny">Delivery failed</span>`;
      }
      return `
        <div class="mail-row ${active ? 'active' : ''} ${unread ? 'unread' : ''}" data-open-msg="${esc(m.id)}">
          <div class="mail-row-top">
            <span class="mail-sender">${unread ? '<span class="unread-dot"></span>' : ''}${esc(counterpart)}</span>
            <span class="muted small">${esc(shortTime(m.created_at))}</span>
          </div>
          <div class="mail-subject">${esc(m.subject || '(No subject)')}</div>
          <div class="row" style="justify-content:space-between;flex-wrap:nowrap;gap:6px;">
            <span class="mail-snippet">${esc(preview)}</span>
            ${deliveryBadge}
          </div>
        </div>
      `;
    }).join('');

    listEl.querySelectorAll('[data-open-msg]').forEach(row => {
      row.addEventListener('click', async () => {
        const id = row.dataset.openMsg;
        state.mail.selectedMessageId = id;
        const msg = state.mail.messages.find(x => x.id === id);
        state.mail.viewMode = msg && msg.html_body ? 'html' : 'text';
        if (msg && !msg.read) {
          msg.read = true;
          try { await api(`/sim/mail/messages/${encodeURIComponent(id)}/read`, { method: 'POST' }); } catch {}
          refreshMail(true);
        } else {
          renderMailList();
          renderMailReader();
        }
      });
    });
  }

  function formatAddr(a) {
    if (!a) return '';
    return a.name ? `${a.name} <${a.address}>` : a.address;
  }

  function renderMailReader() {
    const reader = document.getElementById('mail-reader');
    const msg = state.mail.messages.find(m => m.id === state.mail.selectedMessageId);
    if (!msg) {
      reader.innerHTML = `
        <div class="empty-state" style="height:100%;">
          <strong style="color:var(--text);">Select an email to read</strong>
          <span>Click any message on the left, or compose a new email to Relay.</span>
        </div>`;
      return;
    }

    const toStr = (msg.to || []).map(formatAddr).join(', ');
    const ccStr = (msg.cc || []).map(formatAddr).join(', ');
    const hasBoth = Boolean(msg.html_body && msg.text_body);
    const showingHTML = Boolean(msg.html_body) && state.mail.viewMode !== 'text';

    let deliveryBanner = '';
    if (msg.delivery) {
      if (msg.delivery.ok) {
        deliveryBanner = `<div class="banner allow" style="margin:12px 0 0;">Delivered to Relay (${esc(msg.delivery.status_code)}) · <span class="mono small">${esc(msg.delivery.target_url)}</span></div>`;
      } else {
        deliveryBanner = `<div class="banner deny" style="margin:12px 0 0;"><strong>Delivery to Relay failed:</strong> ${esc(msg.delivery.error || 'unreachable')}</div>`;
      }
    }

    const headerLines = [
      `Message-ID: ${msg.message_id || '-'}`,
      msg.reply_to ? `Reply-To: ${msg.reply_to}` : null,
      msg.in_reply_to ? `In-Reply-To: ${msg.in_reply_to}` : null,
      (msg.references && msg.references.length) ? `References: ${msg.references.join(' ')}` : null,
      ...Object.entries(msg.headers || {}).map(([k, v]) => `${k}: ${v}`)
    ].filter(Boolean).join('\n');

    reader.innerHTML = `
      <div class="mail-reader-head">
        <div class="row" style="justify-content:space-between;align-items:flex-start;gap:12px;">
          <h2 style="margin:0;">${esc(msg.subject || '(No subject)')}</h2>
          <div class="row" style="flex-shrink:0;">
            <button id="btn-reply-msg" class="primary sm">Reply</button>
            <button id="btn-delete-msg" class="sm danger">Delete</button>
          </div>
        </div>
        <div style="margin-top:12px;display:grid;gap:3px;font-size:13px;">
          <div><span class="muted">From:</span> <strong>${esc(formatAddr(msg.from))}</strong></div>
          <div><span class="muted">To:</span> ${esc(toStr)}</div>
          ${ccStr ? `<div><span class="muted">Cc:</span> ${esc(ccStr)}</div>` : ''}
          ${msg.reply_to ? `<div><span class="muted">Reply-To:</span> <span class="mono small">${esc(msg.reply_to)}</span></div>` : ''}
          <div class="muted small">${esc(new Date(msg.created_at).toLocaleString())}</div>
        </div>
        ${deliveryBanner}
      </div>

      <div class="mail-reader-body">
        ${hasBoth ? `
          <div class="row" style="justify-content:flex-end;margin-bottom:10px;">
            <div class="folder-toggle">
              <button class="folder-btn ${showingHTML ? 'active' : ''}" id="btn-view-html">HTML</button>
              <button class="folder-btn ${!showingHTML ? 'active' : ''}" id="btn-view-text">Plain Text</button>
            </div>
          </div>` : ''}
        ${showingHTML
          ? `<iframe id="mail-html-frame" class="mail-iframe" sandbox="" title="Email content"></iframe>`
          : `<div class="mail-text-body">${esc(msg.text_body || '(Empty message)')}</div>`}

        <details class="subtle" style="margin-top:22px;">
          <summary>Technical headers</summary>
          <pre style="margin-top:6px;">${esc(headerLines)}</pre>
        </details>
      </div>
    `;

    if (showingHTML) {
      const iframe = document.getElementById('mail-html-frame');
      if (iframe) {
        iframe.srcdoc = msg.html_body;
      }
    }

    const htmlBtn = document.getElementById('btn-view-html');
    const textBtn = document.getElementById('btn-view-text');
    if (htmlBtn) htmlBtn.addEventListener('click', () => { state.mail.viewMode = 'html'; renderMailReader(); });
    if (textBtn) textBtn.addEventListener('click', () => { state.mail.viewMode = 'text'; renderMailReader(); });

    document.getElementById('btn-reply-msg').addEventListener('click', () => openComposeModal(msg));
    document.getElementById('btn-delete-msg').addEventListener('click', async () => {
      try {
        await api(`/sim/mail/messages/${encodeURIComponent(msg.id)}`, { method: 'DELETE' });
        state.mail.selectedMessageId = null;
        showToast('Message deleted');
        refreshMail();
      } catch (e) { showToast(e.message); }
    });
  }

  function openComposeModal(replyToMsg) {
    const isReply = Boolean(replyToMsg);
    const currentMB = state.mail.mailboxes.find(m => m.address === state.mail.selectedMailbox);
    const defaultFrom = (currentMB && currentMB.kind === 'customer')
      ? currentMB.address
      : (state.mail.mailboxes.find(m => m.kind === 'customer')?.address || state.mail.selectedMailbox || 'alice@example.com');

    let defaultTo = 'support@td.de';
    let defaultSubject = '';
    let inReplyTo = '';
    let references = [];

    if (isReply) {
      defaultTo = replyToMsg.reply_to || (replyToMsg.from && replyToMsg.from.address) || 'support@td.de';
      const subj = replyToMsg.subject || '';
      defaultSubject = /^re:/i.test(subj) ? subj : ('Re: ' + subj);
      inReplyTo = replyToMsg.message_id || '';
      references = Array.from(new Set([...(replyToMsg.references || []), ...(inReplyTo ? [inReplyTo] : [])]));
    }

    const fromOptions = state.mail.mailboxes.map(mb =>
      `<option value="${esc(mb.address)}" ${mb.address === defaultFrom ? 'selected' : ''}>${esc(mb.name)} &lt;${esc(mb.address)}&gt;</option>`
    ).join('');

    openModal({
      title: isReply ? 'Reply to Email' : 'Compose New Email',
      submitLabel: 'Send to Relay',
      html: `
        <div class="form-grid">
          <label>From
            <select id="m-from">${fromOptions}</select>
          </label>
          <label>To
            <input id="m-to" value="${esc(defaultTo)}" placeholder="support@td.de" required>
          </label>
        </div>
        <label>Subject
          <input id="m-subject" value="${esc(defaultSubject)}" placeholder="VPN disconnects on Wi-Fi" required>
        </label>
        <label>Message
          <textarea id="m-body" rows="6" placeholder="Write your message..." required></textarea>
        </label>

        <details class="subtle">
          <summary>Test edge cases</summary>
          <div style="display:flex;flex-direction:column;gap:8px;margin-top:6px;">
            <label class="checkbox-inline">
              <input id="m-strip-threading" type="checkbox">
              Strip In-Reply-To / References &amp; use plain support@td.de
            </label>
            <label class="checkbox-inline">
              <input id="m-auto-reply" type="checkbox">
              Send as Out-of-Office / Auto-Reply (Auto-Submitted: auto-replied)
            </label>
            <label style="margin:6px 0 0;">Inbound Webhook URL (optional override)
              <input id="m-webhook" value="${esc(relayURL + '/api/v1/inbound/email')}">
            </label>
          </div>
        </details>
      `,
      onSubmit: async root => {
        const fromAddr = root.querySelector('#m-from').value;
        const fromMB = state.mail.mailboxes.find(m => m.address === fromAddr);
        const toAddrs = parseList(root.querySelector('#m-to').value).map(addr => ({ address: addr }));
        const payload = {
          from_address: fromAddr,
          from_name: fromMB ? fromMB.name : fromAddr,
          to: toAddrs,
          cc: [],
          subject: root.querySelector('#m-subject').value.trim(),
          text_body: root.querySelector('#m-body').value,
          html_body: '',
          in_reply_to: inReplyTo,
          references: references,
          strip_threading: root.querySelector('#m-strip-threading').checked,
          auto_reply: root.querySelector('#m-auto-reply').checked,
          webhook_url: root.querySelector('#m-webhook').value.trim()
        };

        const res = await api('/sim/mail/send-inbound', {
          method: 'POST',
          body: JSON.stringify(payload)
        });

        state.mail.selectedMailbox = fromAddr;
        state.mail.folder = 'sent';
        state.mail.selectedMessageId = res.message ? res.message.id : null;
        await refreshMail();

        if (res.delivery && res.delivery.ok) {
          showToast(`Delivered to Relay (${res.delivery.status_code})`);
        } else {
          showToast(`Saved in Sent, but Relay delivery failed: ${(res.delivery && res.delivery.error) || 'offline'}`);
        }
      }
    });
  }

  function openAddMailboxModal() {
    openModal({
      title: 'Add Simulated Mailbox',
      submitLabel: 'Add Mailbox',
      html: `
        <div class="form-grid">
          <label>Display Name
            <input id="mb-name" placeholder="Clara Weber" required>
          </label>
          <label>Email Address
            <input id="mb-addr" type="email" placeholder="clara@example.com" required>
          </label>
        </div>
        <label>Mailbox Type
          <select id="mb-kind">
            <option value="customer">Customer mailbox</option>
            <option value="support">Support mailbox (Relay queue)</option>
          </select>
        </label>
      `,
      onSubmit: async root => {
        const mb = await api('/sim/mail/mailboxes', {
          method: 'POST',
          body: JSON.stringify({
            name: root.querySelector('#mb-name').value.trim(),
            address: root.querySelector('#mb-addr').value.trim(),
            kind: root.querySelector('#mb-kind').value
          })
        });
        state.mail.selectedMailbox = mb.address;
        state.mail.folder = 'inbox';
        state.mail.selectedMessageId = null;
        showToast('Added mailbox ' + mb.address);
        await refreshMail();
      }
    });
  }

  if (simMode) {
    document.getElementById('btn-compose-mail').addEventListener('click', () => openComposeModal(null));
    document.getElementById('btn-add-mailbox').addEventListener('click', openAddMailboxModal);
    document.getElementById('btn-refresh-mail').addEventListener('click', () => refreshMail());
    document.querySelectorAll('.folder-btn').forEach(btn => {
      btn.addEventListener('click', () => {
        state.mail.folder = btn.dataset.folder;
        state.mail.selectedMessageId = null;
        refreshMail();
      });
    });
  }

  // --- Tab 2: Customer Portal ---

  function renderPortalCustomerSelect() {
    const sel = document.getElementById('portal-customer-select');
    if (!sel) return;
    const prev = sel.value;
    const customers = state.mail.mailboxes.filter(m => m.kind === 'customer');
    sel.innerHTML = customers.map(c =>
      `<option value="${esc(c.address)}">${esc(c.name)} &lt;${esc(c.address)}&gt;</option>`
    ).join('') + `<option value="__custom__">Custom customer…</option>`;
    if (prev && (prev === '__custom__' || customers.some(c => c.address === prev))) {
      sel.value = prev;
    }
    togglePortalCustomFields();
  }

  function togglePortalCustomFields() {
    const sel = document.getElementById('portal-customer-select');
    const customBox = document.getElementById('portal-custom-customer');
    if (!sel || !customBox) return;
    customBox.style.display = sel.value === '__custom__' ? 'grid' : 'none';
  }

  async function refreshPortal() {
    if (!simMode) return;
    try {
      const res = await api('/sim/portal/tickets');
      state.portalTickets = res.tickets || [];
      renderPortalTickets();
    } catch (e) {
      showToast('Failed to load portal tickets: ' + e.message);
    }
  }

  function openCustomerMailbox(email) {
    state.mail.selectedMailbox = email.toLowerCase();
    state.mail.folder = 'inbox';
    state.mail.selectedMessageId = null;
    switchTab('mailboxes');
  }

  function renderPortalTickets() {
    const box = document.getElementById('portal-recent-list');
    if (!box) return;
    if (!state.portalTickets.length) {
      box.innerHTML = '<p class="muted">No tickets submitted yet. Use the form on the left to trigger Relay\'s intake API.</p>';
      return;
    }
    box.innerHTML = state.portalTickets.map(t => `
      <div class="ticket-item">
        <div class="row" style="justify-content:space-between;">
          <div class="row" style="gap:6px;">
            ${t.hruid ? `<span class="badge info mono">${esc(t.hruid)}</span>` : ''}
            <span class="badge ${t.ok ? 'allow' : 'deny'}">${t.ok ? `HTTP ${t.status_code || 201}` : 'Failed'}</span>
            <span class="badge">${esc(t.queue_slug)}</span>
            <span class="badge">${esc(t.priority)}</span>
          </div>
          <span class="muted small">${esc(shortTime(t.created_at))}</span>
        </div>
        <strong style="font-size:13.5px;">${esc(t.title)}</strong>
        <div class="row" style="justify-content:space-between;">
          <span class="muted small">${esc(t.customer_name)} &lt;${esc(t.customer_email)}&gt;</span>
          <button type="button" class="xs ghost" data-jump-mailbox="${esc(t.customer_email)}" style="color:var(--accent);">Open Mailbox →</button>
        </div>
        ${!t.ok && t.error ? `<div class="small" style="color:var(--deny);">${esc(t.error)}</div>` : ''}
      </div>
    `).join('');

    box.querySelectorAll('[data-jump-mailbox]').forEach(btn => {
      btn.addEventListener('click', () => openCustomerMailbox(btn.dataset.jumpMailbox));
    });
  }

  if (simMode) {
    document.getElementById('portal-customer-select').addEventListener('change', togglePortalCustomFields);
    document.getElementById('btn-refresh-portal').addEventListener('click', refreshPortal);

    document.getElementById('portal-ticket-form').addEventListener('submit', async e => {
      e.preventDefault();
      const submitBtn = document.getElementById('btn-portal-submit');
      const resultEl = document.getElementById('portal-result');
      const selVal = document.getElementById('portal-customer-select').value;

      let customerName = '';
      let customerEmail = '';
      if (selVal === '__custom__') {
        customerName = document.getElementById('portal-custom-name').value.trim();
        customerEmail = document.getElementById('portal-custom-email').value.trim();
      } else {
        const mb = state.mail.mailboxes.find(m => m.address === selVal);
        customerEmail = selVal;
        customerName = mb ? mb.name : selVal;
      }

      if (!customerEmail) {
        showToast('Please enter a customer email address');
        return;
      }

      submitBtn.disabled = true;
      submitBtn.textContent = 'Submitting…';
      resultEl.style.display = 'none';

      try {
        const rec = await api('/sim/portal/tickets', {
          method: 'POST',
          body: JSON.stringify({
            title: document.getElementById('portal-title').value.trim(),
            description: document.getElementById('portal-description').value,
            priority: document.getElementById('portal-priority').value,
            queue_slug: document.getElementById('portal-queue').value.trim() || 'general',
            customer_name: customerName,
            customer_email: customerEmail,
            tags: parseList(document.getElementById('portal-tags').value)
          })
        });

        resultEl.style.display = 'block';
        if (rec.ok) {
          const label = rec.hruid ? `Created ${rec.hruid}` : `Ticket created (HTTP ${rec.status_code})`;
          resultEl.innerHTML = `
            <div class="banner allow">
              <div class="row" style="justify-content:space-between;">
                <strong>${esc(label)}</strong>
                <button type="button" class="sm primary" id="btn-portal-open-mb">Open ${esc(rec.customer_name)}'s Mailbox →</button>
              </div>
              <div class="small" style="margin-top:4px;color:var(--text-secondary);">Check the customer's inbox to view Relay's confirmation email.</div>
            </div>`;
          document.getElementById('btn-portal-open-mb').addEventListener('click', () => openCustomerMailbox(rec.customer_email));
          document.getElementById('portal-title').value = '';
          document.getElementById('portal-description').value = '';
          document.getElementById('portal-tags').value = '';
          showToast(label);
        } else {
          resultEl.innerHTML = `
            <div class="banner deny">
              <strong>Could not create ticket in Relay</strong>
              <div class="small" style="margin-top:4px;">${esc(rec.error || 'Relay did not accept the request')}</div>
            </div>`;
        }
        await Promise.all([refreshPortal(), refreshMail(true)]);
      } catch (err) {
        resultEl.style.display = 'block';
        resultEl.innerHTML = `<div class="banner deny"><strong>Error:</strong> ${esc(err.message)}</div>`;
      } finally {
        submitBtn.disabled = false;
        submitBtn.textContent = 'Create Ticket';
      }
    });
  }

  // --- Tab 3: Identity & Employees + Full Directory CRUD ---

  async function refreshIAM(preferredTenantId) {
    try {
      const prevDirTenant = preferredTenantId ?? document.getElementById('dir-tenant-select').value;
      const prevEvalTenant = document.getElementById('eval-tenant').value;
      const prevOAuthClient = document.getElementById('oauth-client-select').value;

      const [tenants, clients] = await Promise.all([
        api('/api/v1/tenants'),
        api('/api/v1/clients')
      ]);
      state.tenants = tenants || [];
      state.clients = clients || [];

      if (simMode) {
        const sc = await api('/sim/scenarios');
        state.scenarios = sc.scenarios || [];
        state.activeScenario = sc.active || null;
        renderScenarioSelect();
      } else {
        document.getElementById('active-scenario-pill').textContent = 'Strict Mode';
      }

      renderSelectors(prevDirTenant, prevEvalTenant, prevOAuthClient);
      await renderDirectory();
    } catch (e) {
      showToast('Failed to load IAM state: ' + e.message);
    }
  }

  function renderScenarioSelect() {
    const pill = document.getElementById('active-scenario-pill');
    if (pill && state.activeScenario) {
      pill.textContent = state.activeScenario.name || state.activeScenario.id || 'Simulator';
    }
    const sel = document.getElementById('scenario-select');
    if (sel) {
      sel.innerHTML = state.scenarios.map(s =>
        `<option value="${esc(s.id)}" ${s.active ? 'selected' : ''}>${esc(s.name)} (${esc(s.id)})</option>`
      ).join('');
    }
    const saveBtn = document.getElementById('btn-save-scenario');
    if (saveBtn) {
      const file = state.activeScenario && state.activeScenario.file;
      saveBtn.textContent = file ? `Save (${file})` : 'Save to File';
      saveBtn.disabled = !file;
    }
  }

  function renderSelectors(prevDirTenant, prevEvalTenant, prevOAuthClient) {
    const authClients = state.clients.filter(c => (c.grant_types || []).includes('authorization_code'));
    const oauthSel = document.getElementById('oauth-client-select');
    if (oauthSel) {
      oauthSel.innerHTML = authClients.map(c =>
        `<option value="${esc(c.id)}">${esc(c.name)} (${esc(c.id)})</option>`
      ).join('');
      if (prevOAuthClient && authClients.some(c => c.id === prevOAuthClient)) {
        oauthSel.value = prevOAuthClient;
      }
    }

    const tenantOpts = state.tenants.map(t =>
      `<option value="${esc(t.id)}">${esc(t.name)} (${esc(t.slug || t.id)})</option>`
    ).join('');
    const evalSel = document.getElementById('eval-tenant');
    const dirSel = document.getElementById('dir-tenant-select');
    evalSel.innerHTML = tenantOpts;
    dirSel.innerHTML = tenantOpts;
    dirSel.style.display = state.tenants.length > 1 ? 'inline-block' : 'none';

    if (prevEvalTenant && state.tenants.some(t => t.id === prevEvalTenant)) evalSel.value = prevEvalTenant;
    if (prevDirTenant && state.tenants.some(t => t.id === prevDirTenant)) dirSel.value = prevDirTenant;
  }

  async function renderDirectory() {
    const tid = document.getElementById('dir-tenant-select').value || (state.tenants[0] && state.tenants[0].id) || '';
    state.dir.tenantId = tid;

    // Advanced Tenants table
    document.getElementById('dir-tenants').innerHTML = state.tenants.length ? `
      <table>
        <thead><tr><th>Tenant</th><th>Slug</th><th>Status</th><th class="actions-cell">Actions</th></tr></thead>
        <tbody>${state.tenants.map(t => `
          <tr>
            <td><strong>${esc(t.name)}</strong><div class="muted small mono">${esc(t.id)}</div></td>
            <td class="mono">${esc(t.slug)}</td>
            <td><span class="badge ${t.status === 'active' ? 'allow' : 'deny'}">${esc(t.status)}</span></td>
            <td class="actions-cell">
              <button class="xs" data-edit-tenant="${esc(t.id)}">Edit</button>
              <button class="xs danger" data-delete-tenant="${esc(t.id)}">Delete</button>
            </td>
          </tr>`).join('')}</tbody>
      </table>` : '<p class="muted">No tenants yet.</p>';

    // Advanced Clients table
    document.getElementById('dir-clients').innerHTML = state.clients.length ? `
      <table>
        <thead><tr><th>Client</th><th>Type</th><th>Grants / Scopes</th><th class="actions-cell">Actions</th></tr></thead>
        <tbody>${state.clients.map(c => `
          <tr>
            <td>
              <strong>${esc(c.name)}</strong>
              <div class="muted small mono">${esc(c.id)}${c.subject ? ' · sub:' + esc(c.subject) : ''}</div>
            </td>
            <td><span class="badge">${esc(c.type)}</span></td>
            <td class="mono small">
              ${esc((c.grant_types || []).join(', '))}
              ${(c.allowed_scopes && c.allowed_scopes.length) ? `<div class="muted">${esc(c.allowed_scopes.join(' '))}</div>` : ''}
            </td>
            <td class="actions-cell">
              <button class="xs" data-edit-client="${esc(c.id)}">Edit</button>
              <button class="xs danger" data-delete-client="${esc(c.id)}">Delete</button>
            </td>
          </tr>`).join('')}</tbody>
      </table>` : '<p class="muted">No OAuth clients yet.</p>';

    const disabled = !tid;
    ['btn-new-user', 'btn-new-role', 'btn-new-group', 'btn-new-policy'].forEach(id => {
      document.getElementById(id).disabled = disabled;
    });

    if (!tid) {
      state.dir.users = [];
      state.dir.roles = [];
      state.dir.groups = [];
      state.dir.policies = [];
      document.getElementById('employees-grid').innerHTML = '<div class="card"><p class="muted">No tenant found. Expand Advanced Directory to create one.</p></div>';
      wireDirectoryActions();
      return;
    }

    const [users, roles, groups, policies] = await Promise.all([
      api(`/api/v1/tenants/${encodeURIComponent(tid)}/users`),
      api(`/api/v1/tenants/${encodeURIComponent(tid)}/roles`),
      api(`/api/v1/tenants/${encodeURIComponent(tid)}/groups`),
      api(`/api/v1/tenants/${encodeURIComponent(tid)}/policies`)
    ]);
    state.dir.users = users || [];
    state.dir.roles = roles || [];
    state.dir.groups = groups || [];
    state.dir.policies = policies || [];

    // Populate quick-mint user selector in Developer Inspector
    const qmSel = document.getElementById('quick-mint-user');
    if (qmSel) {
      qmSel.innerHTML = state.dir.users.map(u =>
        `<option value="${esc(u.id)}">${esc(u.display_name)} (${esc(u.preferred_username || u.email)})</option>`
      ).join('');
    }

    // Crisp Employee Cards (Tab 3)
    const empGrid = document.getElementById('employees-grid');
    if (!state.dir.users.length) {
      empGrid.innerHTML = '<div class="card"><p class="muted">No employees yet. Click "+ Add Employee" to add one.</p></div>';
    } else {
      empGrid.innerHTML = state.dir.users.map(u => `
        <div class="employee-card">
          <div class="row" style="align-items:center;gap:12px;flex-wrap:nowrap;">
            <span class="avatar">${esc(initials(u.display_name, u.email))}</span>
            <div style="min-width:0;flex:1;">
              <div style="font-weight:700;font-size:14.5px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">${esc(u.display_name)}</div>
              <div class="muted small" style="white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">
                ${u.preferred_username ? `@${esc(u.preferred_username)} · ` : ''}${esc(u.email)}
              </div>
            </div>
            ${u.status !== 'active' ? `<span class="badge deny">${esc(u.status)}</span>` : ''}
          </div>
          ${((u.roles && u.roles.length) || (u.groups && u.groups.length)) ? `
            <div class="row" style="gap:6px;">
              ${(u.roles || []).map(r => `<span class="badge info">${esc(r)}</span>`).join('')}
              ${(u.groups || []).map(g => `<span class="badge">${esc(g)}</span>`).join('')}
            </div>` : ''}
          <div class="row" style="justify-content:flex-end;margin-top:auto;">
            <button class="sm" data-edit-user="${esc(u.id)}">Edit</button>
            <button class="sm danger" data-delete-user="${esc(u.id)}">Delete</button>
          </div>
        </div>
      `).join('');
    }

    document.getElementById('dir-roles').innerHTML = state.dir.roles.length ? `
      <table><thead><tr><th>Role</th><th>Permissions</th><th class="actions-cell">Actions</th></tr></thead>
      <tbody>${state.dir.roles.map(r => `
        <tr>
          <td><strong>${esc(r.name || r.id)}</strong><div class="muted small mono">${esc(r.id)}</div></td>
          <td class="mono small">${esc((r.permissions || []).join(', '))}</td>
          <td class="actions-cell">
            <button class="xs" data-edit-role="${esc(r.id)}">Edit</button>
            <button class="xs danger" data-delete-role="${esc(r.id)}">Delete</button>
          </td>
        </tr>`).join('')}</tbody></table>` : '<p class="muted small">No roles in this tenant.</p>';

    document.getElementById('dir-groups').innerHTML = state.dir.groups.length ? `
      <table><thead><tr><th>Group</th><th>Roles</th><th class="actions-cell">Actions</th></tr></thead>
      <tbody>${state.dir.groups.map(g => `
        <tr>
          <td><strong>${esc(g.name || g.id)}</strong><div class="muted small mono">${esc(g.id)}</div></td>
          <td class="mono small">${esc((g.roles || []).join(', '))}</td>
          <td class="actions-cell">
            <button class="xs" data-edit-group="${esc(g.id)}">Edit</button>
            <button class="xs danger" data-delete-group="${esc(g.id)}">Delete</button>
          </td>
        </tr>`).join('')}</tbody></table>` : '<p class="muted small">No groups in this tenant.</p>';

    document.getElementById('dir-policies').innerHTML = state.dir.policies.length ? `
      <table><thead><tr><th>Policy</th><th>Effect</th><th>Actions</th><th class="actions-cell">Actions</th></tr></thead>
      <tbody>${state.dir.policies.map(p => `
        <tr>
          <td><strong>${esc(p.name)}</strong><div class="muted small mono">${esc(p.id)}</div></td>
          <td><span class="badge ${p.effect === 'allow' ? 'allow' : 'deny'}">${esc(p.effect)}</span></td>
          <td class="mono small">${esc((p.actions || []).join(', '))}</td>
          <td class="actions-cell">
            <button class="xs" data-edit-policy="${esc(p.id)}">Edit</button>
            <button class="xs danger" data-delete-policy="${esc(p.id)}">Delete</button>
          </td>
        </tr>`).join('')}</tbody></table>` : '<p class="muted small">No policies in this tenant.</p>';

    wireDirectoryActions();
  }

  function wireDirectoryActions() {
    const tid = state.dir.tenantId;

    document.querySelectorAll('[data-edit-tenant]').forEach(btn => {
      btn.addEventListener('click', () => {
        const t = state.tenants.find(x => x.id === btn.dataset.editTenant);
        if (t) openTenantModal(t);
      });
    });
    document.querySelectorAll('[data-delete-tenant]').forEach(btn => {
      btn.addEventListener('click', async () => {
        const id = btn.dataset.deleteTenant;
        if (!confirm(`Delete tenant "${id}" and all its users, roles, groups, and policies?`)) return;
        try {
          await api(`/api/v1/tenants/${encodeURIComponent(id)}`, { method: 'DELETE' });
          showToast('Tenant deleted');
          refreshIAM();
        } catch (e) { showToast(e.message); }
      });
    });

    document.querySelectorAll('[data-edit-user]').forEach(btn => {
      btn.addEventListener('click', () => {
        const u = state.dir.users.find(x => x.id === btn.dataset.editUser);
        if (u) openUserModal(tid, u, state.dir.roles, state.dir.groups);
      });
    });
    document.querySelectorAll('[data-delete-user]').forEach(btn => {
      btn.addEventListener('click', async () => {
        const id = btn.dataset.deleteUser;
        if (!confirm(`Delete employee "${id}"?`)) return;
        try {
          await api(`/api/v1/tenants/${encodeURIComponent(tid)}/users/${encodeURIComponent(id)}`, { method: 'DELETE' });
          showToast('Employee deleted');
          refreshIAM(tid);
        } catch (e) { showToast(e.message); }
      });
    });

    document.querySelectorAll('[data-edit-role]').forEach(btn => {
      btn.addEventListener('click', () => {
        const r = state.dir.roles.find(x => x.id === btn.dataset.editRole);
        if (r) openRoleModal(tid, r);
      });
    });
    document.querySelectorAll('[data-delete-role]').forEach(btn => {
      btn.addEventListener('click', async () => {
        const id = btn.dataset.deleteRole;
        if (!confirm(`Delete role "${id}"?`)) return;
        try {
          await api(`/api/v1/tenants/${encodeURIComponent(tid)}/roles/${encodeURIComponent(id)}`, { method: 'DELETE' });
          showToast('Role deleted');
          refreshIAM(tid);
        } catch (e) { showToast(e.message); }
      });
    });

    document.querySelectorAll('[data-edit-group]').forEach(btn => {
      btn.addEventListener('click', () => {
        const g = state.dir.groups.find(x => x.id === btn.dataset.editGroup);
        if (g) openGroupModal(tid, g, state.dir.roles);
      });
    });
    document.querySelectorAll('[data-delete-group]').forEach(btn => {
      btn.addEventListener('click', async () => {
        const id = btn.dataset.deleteGroup;
        if (!confirm(`Delete group "${id}"?`)) return;
        try {
          await api(`/api/v1/tenants/${encodeURIComponent(tid)}/groups/${encodeURIComponent(id)}`, { method: 'DELETE' });
          showToast('Group deleted');
          refreshIAM(tid);
        } catch (e) { showToast(e.message); }
      });
    });

    document.querySelectorAll('[data-edit-policy]').forEach(btn => {
      btn.addEventListener('click', () => {
        const p = state.dir.policies.find(x => x.id === btn.dataset.editPolicy);
        if (p) openPolicyModal(tid, p);
      });
    });
    document.querySelectorAll('[data-delete-policy]').forEach(btn => {
      btn.addEventListener('click', async () => {
        const id = btn.dataset.deletePolicy;
        if (!confirm(`Delete policy "${id}"?`)) return;
        try {
          await api(`/api/v1/tenants/${encodeURIComponent(tid)}/policies/${encodeURIComponent(id)}`, { method: 'DELETE' });
          showToast('Policy deleted');
          refreshIAM(tid);
        } catch (e) { showToast(e.message); }
      });
    });

    document.querySelectorAll('[data-edit-client]').forEach(btn => {
      btn.addEventListener('click', () => {
        const c = state.clients.find(x => x.id === btn.dataset.editClient);
        if (c) openClientModal(c);
      });
    });
    document.querySelectorAll('[data-delete-client]').forEach(btn => {
      btn.addEventListener('click', async () => {
        const id = btn.dataset.deleteClient;
        if (!confirm(`Delete OAuth client "${id}"?`)) return;
        try {
          await api(`/api/v1/clients/${encodeURIComponent(id)}`, { method: 'DELETE' });
          showToast('Client deleted');
          refreshIAM();
        } catch (e) { showToast(e.message); }
      });
    });
  }

  // --- Unified Modal ---

  const modal = document.getElementById('crud-modal');
  const modalForm = document.getElementById('crud-form');
  const modalTitle = document.getElementById('crud-modal-title');
  const modalFields = document.getElementById('crud-modal-fields');
  const modalError = document.getElementById('crud-modal-error');
  const modalSubmit = document.getElementById('crud-modal-submit');
  let activeSubmitHandler = null;

  function setModalError(msg) {
    modalError.style.display = msg ? 'block' : 'none';
    modalError.textContent = msg || '';
  }

  function openModal({ title, submitLabel, html, onSubmit }) {
    modalTitle.textContent = title;
    modalSubmit.textContent = submitLabel || 'Save';
    modalSubmit.disabled = false;
    setModalError('');
    modalFields.innerHTML = html;
    activeSubmitHandler = onSubmit;

    modalFields.querySelectorAll('[data-gen-prefix]').forEach(btn => {
      btn.addEventListener('click', () => {
        const target = modalFields.querySelector(`#${btn.dataset.genTarget}`);
        if (target) target.value = genId(btn.dataset.genPrefix);
      });
    });

    modal.showModal();
  }

  function closeModal() {
    activeSubmitHandler = null;
    if (modal.open) modal.close();
  }

  document.getElementById('crud-modal-close').addEventListener('click', closeModal);
  document.getElementById('crud-modal-cancel').addEventListener('click', closeModal);
  modal.addEventListener('click', e => { if (e.target === modal) closeModal(); });

  modalForm.addEventListener('submit', async e => {
    e.preventDefault();
    if (!activeSubmitHandler) return;
    setModalError('');
    modalSubmit.disabled = true;
    try {
      await activeSubmitHandler(modalFields);
      closeModal();
    } catch (err) {
      setModalError(err.message || String(err));
      modalSubmit.disabled = false;
    }
  });

  function idFieldHtml(id, isEdit, prefix) {
    if (isEdit) {
      return `<label>ID<input id="f-id" value="${esc(id)}" disabled></label>`;
    }
    return `
      <label>ID
        <div class="input-row">
          <input id="f-id" value="${esc(id || genId(prefix))}" required>
          <button type="button" class="sm" data-gen-prefix="${esc(prefix)}" data-gen-target="f-id">Gen ID</button>
        </div>
      </label>`;
  }

  function openTenantModal(existing) {
    const isEdit = Boolean(existing);
    openModal({
      title: isEdit ? `Edit Tenant: ${existing.name}` : 'Create Tenant',
      submitLabel: isEdit ? 'Save Tenant' : 'Create Tenant',
      html: `
        <div class="form-grid">
          ${idFieldHtml(existing?.id, isEdit, 'tnt_')}
          <label>Name<input id="f-name" value="${esc(existing?.name || '')}" required></label>
          <label>Slug<input id="f-slug" value="${esc(existing?.slug || '')}" placeholder="ticket-dev"></label>
          <label>Status
            <select id="f-status">
              <option value="active" ${(existing?.status || 'active') === 'active' ? 'selected' : ''}>active</option>
              <option value="suspended" ${existing?.status === 'suspended' ? 'selected' : ''}>suspended</option>
            </select>
          </label>
        </div>
        <label>Attributes (JSON object)
          <textarea id="f-attrs" class="code-input">${esc(JSON.stringify(existing?.attributes || {}, null, 2))}</textarea>
        </label>
      `,
      onSubmit: async root => {
        const id = root.querySelector('#f-id').value.trim();
        const payload = {
          id,
          name: root.querySelector('#f-name').value.trim(),
          slug: root.querySelector('#f-slug').value.trim() || id,
          status: root.querySelector('#f-status').value,
          attributes: parseJSONField(root.querySelector('#f-attrs').value, 'Attributes', false)
        };
        if (isEdit) {
          await api(`/api/v1/tenants/${encodeURIComponent(id)}`, { method: 'PUT', body: JSON.stringify(payload) });
          showToast('Tenant updated');
        } else {
          await api('/api/v1/tenants', { method: 'POST', body: JSON.stringify(payload) });
          showToast('Tenant created');
        }
        await refreshIAM(id);
      }
    });
  }

  function openUserModal(tid, existing, roles, groups) {
    const isEdit = Boolean(existing);
    const roleHints = (roles || []).map(r => r.id).join(', ');
    const groupHints = (groups || []).map(g => g.id).join(', ');
    const emailVerified = existing ? Boolean(existing.email_verified) : true;
    openModal({
      title: isEdit ? `Edit Employee: ${existing.display_name}` : 'Add Employee',
      submitLabel: isEdit ? 'Save Employee' : 'Add Employee',
      html: `
        <div class="form-grid">
          <label>Display Name<input id="f-display-name" value="${esc(existing?.display_name || '')}" placeholder="Jane Doe" required></label>
          <label>First Name (given_name)<input id="f-given-name" value="${esc(existing?.given_name || '')}" placeholder="Jane"></label>
          <label>Last Name (family_name)<input id="f-family-name" value="${esc(existing?.family_name || '')}" placeholder="Doe"></label>
          <label>Preferred Username<input id="f-pref-user" value="${esc(existing?.preferred_username || '')}" placeholder="jane.doe"></label>
          <label>Email<input id="f-email" type="email" value="${esc(existing?.email || '')}" placeholder="jane.doe@td.de" required></label>
          ${idFieldHtml(existing?.id, isEdit, 'usr_')}
        </div>
        <details class="subtle" ${isEdit ? '' : ''}>
          <summary>Roles, groups, password &amp; attributes</summary>
          <div class="form-grid" style="margin-top:8px;">
            <label>Password
              <input id="f-password" type="password" placeholder="${isEdit ? 'Leave blank to keep existing' : 'Optional (blank = one-click login)'}">
            </label>
            <label>Status
              <select id="f-status">
                <option value="active" ${(existing?.status || 'active') === 'active' ? 'selected' : ''}>active</option>
                <option value="disabled" ${existing?.status === 'disabled' ? 'selected' : ''}>disabled</option>
              </select>
            </label>
            <label>Roles (comma-separated)
              <input id="f-roles" value="${esc((existing?.roles || []).join(', '))}" placeholder="${esc(roleHints || 'optional')}">
              ${roleHints ? `<span class="hint">Available: ${esc(roleHints)}</span>` : ''}
            </label>
            <label>Groups (comma-separated)
              <input id="f-groups" value="${esc((existing?.groups || []).join(', '))}" placeholder="${esc(groupHints || 'optional')}">
              ${groupHints ? `<span class="hint">Available: ${esc(groupHints)}</span>` : ''}
            </label>
          </div>
          <div class="checkbox-row">
            <label class="checkbox-inline">
              <input id="f-email-verified" type="checkbox" ${emailVerified ? 'checked' : ''}> Email Verified
            </label>
          </div>
          <label>Attributes (JSON object)
            <textarea id="f-attrs" class="code-input">${esc(JSON.stringify(existing?.attributes || {}, null, 2))}</textarea>
          </label>
        </details>
      `,
      onSubmit: async root => {
        const id = root.querySelector('#f-id').value.trim();
        const payload = {
          id,
          email: root.querySelector('#f-email').value.trim(),
          display_name: root.querySelector('#f-display-name').value.trim(),
          given_name: root.querySelector('#f-given-name').value.trim(),
          family_name: root.querySelector('#f-family-name').value.trim(),
          preferred_username: root.querySelector('#f-pref-user').value.trim(),
          status: root.querySelector('#f-status').value,
          email_verified: root.querySelector('#f-email-verified').checked,
          roles: parseList(root.querySelector('#f-roles').value),
          groups: parseList(root.querySelector('#f-groups').value),
          attributes: parseJSONField(root.querySelector('#f-attrs').value, 'Attributes', false)
        };
        const pw = root.querySelector('#f-password').value;
        if (pw) payload.password = pw;

        if (isEdit) {
          await api(`/api/v1/tenants/${encodeURIComponent(tid)}/users/${encodeURIComponent(id)}`, {
            method: 'PUT',
            body: JSON.stringify(payload)
          });
          showToast('Employee updated');
        } else {
          await api(`/api/v1/tenants/${encodeURIComponent(tid)}/users`, {
            method: 'POST',
            body: JSON.stringify(payload)
          });
          showToast('Employee added');
        }
        await refreshIAM(tid);
      }
    });
  }

  function openRoleModal(tid, existing) {
    const isEdit = Boolean(existing);
    openModal({
      title: isEdit ? `Edit Role: ${existing.id}` : 'Create Role',
      submitLabel: isEdit ? 'Save Role' : 'Create Role',
      html: `
        <div class="form-grid">
          ${idFieldHtml(existing?.id, isEdit, 'rol_')}
          <label>Name<input id="f-name" value="${esc(existing?.name || '')}" required></label>
        </div>
        <label>Description<input id="f-desc" value="${esc(existing?.description || '')}"></label>
        <label>Permissions (one per line or comma-separated)
          <textarea id="f-perms" class="code-input" placeholder="tickets:read&#10;tickets:write">${esc((existing?.permissions || []).join('\n'))}</textarea>
        </label>
      `,
      onSubmit: async root => {
        const id = root.querySelector('#f-id').value.trim();
        const payload = {
          id,
          name: root.querySelector('#f-name').value.trim() || id,
          description: root.querySelector('#f-desc').value.trim(),
          permissions: parseList(root.querySelector('#f-perms').value)
        };
        if (isEdit) {
          await api(`/api/v1/tenants/${encodeURIComponent(tid)}/roles/${encodeURIComponent(id)}`, { method: 'PUT', body: JSON.stringify(payload) });
          showToast('Role updated');
        } else {
          await api(`/api/v1/tenants/${encodeURIComponent(tid)}/roles`, { method: 'POST', body: JSON.stringify(payload) });
          showToast('Role created');
        }
        await refreshIAM(tid);
      }
    });
  }

  function openGroupModal(tid, existing, roles) {
    const isEdit = Boolean(existing);
    const roleHints = (roles || []).map(r => r.id).join(', ');
    openModal({
      title: isEdit ? `Edit Group: ${existing.id}` : 'Create Group',
      submitLabel: isEdit ? 'Save Group' : 'Create Group',
      html: `
        <div class="form-grid">
          ${idFieldHtml(existing?.id, isEdit, 'grp_')}
          <label>Name<input id="f-name" value="${esc(existing?.name || '')}" required></label>
        </div>
        <label>Description<input id="f-desc" value="${esc(existing?.description || '')}"></label>
        <label>Inherited Roles (comma-separated)
          <input id="f-roles" value="${esc((existing?.roles || []).join(', '))}" placeholder="${esc(roleHints || 'role_id')}">
        </label>
        <label>Attributes (JSON object)
          <textarea id="f-attrs" class="code-input">${esc(JSON.stringify(existing?.attributes || {}, null, 2))}</textarea>
        </label>
      `,
      onSubmit: async root => {
        const id = root.querySelector('#f-id').value.trim();
        const payload = {
          id,
          name: root.querySelector('#f-name').value.trim() || id,
          description: root.querySelector('#f-desc').value.trim(),
          roles: parseList(root.querySelector('#f-roles').value),
          attributes: parseJSONField(root.querySelector('#f-attrs').value, 'Attributes', false)
        };
        if (isEdit) {
          await api(`/api/v1/tenants/${encodeURIComponent(tid)}/groups/${encodeURIComponent(id)}`, { method: 'PUT', body: JSON.stringify(payload) });
          showToast('Group updated');
        } else {
          await api(`/api/v1/tenants/${encodeURIComponent(tid)}/groups`, { method: 'POST', body: JSON.stringify(payload) });
          showToast('Group created');
        }
        await refreshIAM(tid);
      }
    });
  }

  function openPolicyModal(tid, existing) {
    const isEdit = Boolean(existing);
    openModal({
      title: isEdit ? `Edit Policy: ${existing.id}` : 'Create Policy',
      submitLabel: isEdit ? 'Save Policy' : 'Create Policy',
      html: `
        <div class="form-grid">
          ${idFieldHtml(existing?.id, isEdit, 'pol_')}
          <label>Name<input id="f-name" value="${esc(existing?.name || '')}" required></label>
          <label>Effect
            <select id="f-effect">
              <option value="allow" ${(existing?.effect || 'allow') === 'allow' ? 'selected' : ''}>allow</option>
              <option value="deny" ${existing?.effect === 'deny' ? 'selected' : ''}>deny</option>
            </select>
          </label>
        </div>
        <label>Description<input id="f-desc" value="${esc(existing?.description || '')}"></label>
        <div class="form-grid">
          <label>Principals (one per line or comma)
            <textarea id="f-principals" class="code-input">${esc((existing?.principals || ['*']).join('\n'))}</textarea>
          </label>
          <label>Actions (one per line or comma)
            <textarea id="f-actions" class="code-input">${esc((existing?.actions || []).join('\n'))}</textarea>
          </label>
        </div>
        <label>Resources (one per line or comma)
          <textarea id="f-resources" class="code-input">${esc((existing?.resources || ['*']).join('\n'))}</textarea>
        </label>
        <label>Conditions (JSON array)
          <textarea id="f-conditions" class="code-input">${esc(JSON.stringify(existing?.conditions || [], null, 2))}</textarea>
        </label>
      `,
      onSubmit: async root => {
        const id = root.querySelector('#f-id').value.trim();
        const payload = {
          id,
          name: root.querySelector('#f-name').value.trim() || id,
          description: root.querySelector('#f-desc').value.trim(),
          effect: root.querySelector('#f-effect').value,
          principals: parseList(root.querySelector('#f-principals').value),
          actions: parseList(root.querySelector('#f-actions').value),
          resources: parseList(root.querySelector('#f-resources').value),
          conditions: parseJSONField(root.querySelector('#f-conditions').value, 'Conditions', true)
        };
        if (isEdit) {
          await api(`/api/v1/tenants/${encodeURIComponent(tid)}/policies/${encodeURIComponent(id)}`, { method: 'PUT', body: JSON.stringify(payload) });
          showToast('Policy updated');
        } else {
          await api(`/api/v1/tenants/${encodeURIComponent(tid)}/policies`, { method: 'POST', body: JSON.stringify(payload) });
          showToast('Policy created');
        }
        await refreshIAM(tid);
      }
    });
  }

  function openClientModal(existing) {
    const isEdit = Boolean(existing);
    const grants = existing ? (existing.grant_types || []) : ['authorization_code', 'refresh_token'];
    const selectedTenant = existing ? (existing.tenant_id || '') : (state.dir.tenantId || '');
    const accessTTLSec = existing && existing.access_token_ttl ? Math.round(existing.access_token_ttl / 1e9) : '';
    const refreshTTLSec = existing && existing.refresh_token_ttl ? Math.round(existing.refresh_token_ttl / 1e9) : '';
    const tenantOptions = `<option value="">(Multi-tenant / Any)</option>` + state.tenants.map(t =>
      `<option value="${esc(t.id)}" ${selectedTenant === t.id ? 'selected' : ''}>${esc(t.name)} (${esc(t.slug || t.id)})</option>`
    ).join('');

    openModal({
      title: isEdit ? `Edit OAuth Client: ${existing.id}` : 'Create OAuth Client',
      submitLabel: isEdit ? 'Save Client' : 'Create Client',
      html: `
        <div class="form-grid">
          ${idFieldHtml(existing?.id, isEdit, 'cli_')}
          <label>Name<input id="f-name" value="${esc(existing?.name || '')}" required></label>
          <label>Tenant<select id="f-tenant">${tenantOptions}</select></label>
          <label>Type
            <select id="f-type">
              <option value="public" ${(existing?.type || 'public') === 'public' ? 'selected' : ''}>public (SPA / PKCE)</option>
              <option value="confidential" ${existing?.type === 'confidential' ? 'selected' : ''}>confidential</option>
              <option value="service_account" ${existing?.type === 'service_account' ? 'selected' : ''}>service_account (M2M)</option>
            </select>
          </label>
          <label>Client Secret
            <input id="f-secret" type="password" placeholder="${isEdit ? 'Leave blank to keep existing' : 'For confidential / service_account'}">
          </label>
          <label>Custom Subject (M2M sub)
            <input id="f-subject" value="${esc(existing?.subject || '')}" placeholder="e.g. svc_customer_portal">
          </label>
          <label>Audiences (comma-separated)
            <input id="f-audiences" value="${esc((existing?.audiences || []).join(', '))}" placeholder="ticketsys-api">
          </label>
          <label>Allowed Scopes (comma-separated)
            <input id="f-scopes" value="${esc((existing?.allowed_scopes || ['openid', 'profile', 'email', 'offline_access']).join(', '))}">
          </label>
        </div>
        <div class="small muted" style="font-weight:600;margin-bottom:4px;">Grant Types</div>
        <div class="checkbox-row">
          <label class="checkbox-inline"><input type="checkbox" name="f-grant" value="authorization_code" ${grants.includes('authorization_code') ? 'checked' : ''}> authorization_code</label>
          <label class="checkbox-inline"><input type="checkbox" name="f-grant" value="refresh_token" ${grants.includes('refresh_token') ? 'checked' : ''}> refresh_token</label>
          <label class="checkbox-inline"><input type="checkbox" name="f-grant" value="client_credentials" ${grants.includes('client_credentials') ? 'checked' : ''}> client_credentials</label>
        </div>
        <div class="form-grid">
          <label>Redirect URIs (one per line)
            <textarea id="f-redirects" class="code-input">${esc((existing?.redirect_uris || []).join('\n'))}</textarea>
          </label>
          <label>Post-Logout Redirect URIs (one per line)
            <textarea id="f-post-logout" class="code-input">${esc((existing?.post_logout_redirect_uris || []).join('\n'))}</textarea>
          </label>
          <label>Access Token TTL (seconds)
            <input id="f-access-ttl" type="number" min="0" value="${esc(accessTTLSec)}" placeholder="default (900)">
          </label>
          <label>Refresh Token TTL (seconds)
            <input id="f-refresh-ttl" type="number" min="0" value="${esc(refreshTTLSec)}" placeholder="default (86400)">
          </label>
        </div>
        <div class="form-grid">
          <label>Service Account Roles (comma)
            <input id="f-roles" value="${esc((existing?.roles || []).join(', '))}">
          </label>
          <label>Attributes (JSON object)
            <textarea id="f-attrs" class="code-input">${esc(JSON.stringify(existing?.attributes || {}, null, 2))}</textarea>
          </label>
        </div>
      `,
      onSubmit: async root => {
        const id = root.querySelector('#f-id').value.trim();
        const grantTypes = Array.from(root.querySelectorAll('input[name="f-grant"]:checked')).map(el => el.value);
        const payload = {
          id,
          tenant_id: root.querySelector('#f-tenant').value,
          name: root.querySelector('#f-name').value.trim() || id,
          type: root.querySelector('#f-type').value,
          subject: root.querySelector('#f-subject').value.trim(),
          audiences: parseList(root.querySelector('#f-audiences').value),
          grant_types: grantTypes,
          allowed_scopes: parseList(root.querySelector('#f-scopes').value),
          roles: parseList(root.querySelector('#f-roles').value),
          redirect_uris: parseLines(root.querySelector('#f-redirects').value),
          post_logout_redirect_uris: parseLines(root.querySelector('#f-post-logout').value),
          access_token_ttl_seconds: parseInt(root.querySelector('#f-access-ttl').value, 10) || 0,
          refresh_token_ttl_seconds: parseInt(root.querySelector('#f-refresh-ttl').value, 10) || 0,
          attributes: parseJSONField(root.querySelector('#f-attrs').value, 'Attributes', false)
        };
        const secret = root.querySelector('#f-secret').value;
        if (secret) payload.secret = secret;

        if (isEdit) {
          await api(`/api/v1/clients/${encodeURIComponent(id)}`, { method: 'PUT', body: JSON.stringify(payload) });
          showToast('Client updated');
        } else {
          await api('/api/v1/clients', { method: 'POST', body: JSON.stringify(payload) });
          showToast('Client created');
        }
        await refreshIAM();
      }
    });
  }

  // --- Developer Inspector Actions ---

  async function evaluatePolicy() {
    let resAttrs = {}, ctx = {};
    try { resAttrs = JSON.parse(document.getElementById('eval-resource-attrs').value || '{}'); }
    catch { showToast('Invalid Resource Attributes JSON'); return; }
    try { ctx = JSON.parse(document.getElementById('eval-context').value || '{}'); }
    catch { showToast('Invalid Request Context JSON'); return; }

    try {
      const result = await api('/api/v1/authz/evaluate', {
        method: 'POST',
        body: JSON.stringify({
          tenant_id: document.getElementById('eval-tenant').value,
          subject_type: document.getElementById('eval-subject-type').value,
          subject_id: document.getElementById('eval-subject-id').value.trim(),
          action: document.getElementById('eval-action').value.trim(),
          resource: document.getElementById('eval-resource').value.trim(),
          resource_attributes: resAttrs,
          context: ctx
        })
      });
      const cls = result.allowed ? 'allow' : 'deny';
      document.getElementById('eval-result').innerHTML = `
        <div class="banner ${cls}">
          <strong>${result.allowed ? 'ALLOW' : 'DENY'}</strong> — ${esc(result.reason)}
        </div>
        <pre>${esc(JSON.stringify(result, null, 2))}</pre>
      `;
    } catch (e) { showToast(e.message); }
  }

  async function inspectToken() {
    const token = document.getElementById('inspect-token-input').value.trim();
    if (!token) return;
    try {
      const rep = await api('/api/v1/tokens/inspect', {
        method: 'POST',
        body: JSON.stringify({ token })
      });
      const cls = rep.valid ? 'allow' : 'deny';
      document.getElementById('inspect-output').innerHTML = `
        <div class="banner ${cls}">
          <strong>${rep.valid ? 'VALID & ACTIVE' : 'INVALID / INACTIVE'}</strong>
          ${rep.revoked ? ' <span class="badge deny">REVOKED</span>' : ''}
          ${rep.expired ? ' <span class="badge deny">EXPIRED</span>' : ''}
          ${rep.error ? `<div class="small">${esc(rep.error)}</div>` : ''}
        </div>
        <div><strong class="small">Claims</strong><pre>${esc(JSON.stringify(rep.claims || {}, null, 2))}</pre></div>
        <div style="margin-top:8px;"><strong class="small">Header</strong><pre>${esc(JSON.stringify(rep.header || {}, null, 2))}</pre></div>
      `;
    } catch (e) { showToast(e.message); }
  }

  async function loadAudit() {
    const cat = document.getElementById('audit-filter-category').value;
    const out = document.getElementById('audit-filter-outcome').value;
    const qs = new URLSearchParams({ limit: '80' });
    if (cat) qs.set('category', cat);
    if (out) qs.set('outcome', out);
    try {
      const events = await api('/api/v1/audit?' + qs.toString());
      document.getElementById('audit-table').innerHTML = `
        <table>
          <thead><tr><th>Time</th><th>Action</th><th>Actor</th><th>Outcome</th></tr></thead>
          <tbody>${(events || []).map(ev => `
            <tr>
              <td class="mono muted small">${esc(shortTime(ev.timestamp))}</td>
              <td class="mono small">${esc(ev.action)}<div class="muted">${esc(ev.resource || '')}</div></td>
              <td class="mono small">${esc(ev.actor_id || '-')}</td>
              <td><span class="badge ${(ev.outcome === 'allow' || ev.outcome === 'success') ? 'allow' : 'deny'}">${esc(ev.outcome)}</span></td>
            </tr>`).join('')}</tbody>
        </table>`;
    } catch (e) { showToast(e.message); }
  }

  // --- Wire Global Controls ---

  document.getElementById('dir-tenant-select').addEventListener('change', renderDirectory);
  document.getElementById('btn-new-tenant').addEventListener('click', () => openTenantModal(null));
  document.getElementById('btn-new-user').addEventListener('click', () => {
    if (state.dir.tenantId) openUserModal(state.dir.tenantId, null, state.dir.roles, state.dir.groups);
  });
  document.getElementById('btn-new-role').addEventListener('click', () => {
    if (state.dir.tenantId) openRoleModal(state.dir.tenantId, null);
  });
  document.getElementById('btn-new-group').addEventListener('click', () => {
    if (state.dir.tenantId) openGroupModal(state.dir.tenantId, null, state.dir.roles);
  });
  document.getElementById('btn-new-policy').addEventListener('click', () => {
    if (state.dir.tenantId) openPolicyModal(state.dir.tenantId, null);
  });
  document.getElementById('btn-new-client').addEventListener('click', () => openClientModal(null));
  document.getElementById('btn-quick-pkce').addEventListener('click', () => launchPKCE(state.dir.tenantId));

  document.getElementById('btn-start-pkce').addEventListener('click', () => launchPKCE(state.dir.tenantId));
  document.getElementById('btn-evaluate').addEventListener('click', evaluatePolicy);
  document.getElementById('btn-inspect-token').addEventListener('click', inspectToken);
  document.getElementById('btn-refresh-audit').addEventListener('click', loadAudit);
  document.getElementById('audit-filter-category').addEventListener('change', loadAudit);
  document.getElementById('audit-filter-outcome').addEventListener('change', loadAudit);

  document.getElementById('btn-load-last-access').addEventListener('click', () => {
    const t = getLastTokens();
    if (!t || !t.access_token) { showToast('No saved access token yet'); return; }
    document.getElementById('inspect-token-input').value = t.access_token;
    inspectToken();
  });
  document.getElementById('btn-load-last-refresh').addEventListener('click', () => {
    const t = getLastTokens();
    if (!t || !t.refresh_token) { showToast('No saved refresh token yet'); return; }
    document.getElementById('inspect-token-input').value = t.refresh_token;
    inspectToken();
  });

  document.getElementById('btn-userinfo').addEventListener('click', async () => {
    const tok = document.getElementById('inspect-token-input').value.trim();
    const res = await fetch('/oauth/userinfo', { headers: { Authorization: 'Bearer ' + tok } });
    const data = await res.json();
    document.getElementById('inspect-output').innerHTML = `<strong class="small">/oauth/userinfo (${res.status})</strong><pre>${esc(JSON.stringify(data, null, 2))}</pre>`;
  });

  document.getElementById('btn-introspect').addEventListener('click', async () => {
    const tok = document.getElementById('inspect-token-input').value.trim();
    const res = await fetch('/oauth/introspect', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ token: tok }).toString()
    });
    const data = await res.json();
    document.getElementById('inspect-output').innerHTML = `<strong class="small">/oauth/introspect (${res.status})</strong><pre>${esc(JSON.stringify(data, null, 2))}</pre>`;
  });

  document.getElementById('btn-revoke').addEventListener('click', async () => {
    const tok = document.getElementById('inspect-token-input').value.trim();
    await fetch('/oauth/revoke', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ token: tok }).toString()
    });
    showToast('Token revoked');
    inspectToken();
  });

  document.getElementById('btn-run-cc').addEventListener('click', async () => {
    const body = new URLSearchParams({
      grant_type: 'client_credentials',
      client_id: document.getElementById('cc-client-id').value.trim(),
      client_secret: document.getElementById('cc-client-secret').value.trim(),
      scope: document.getElementById('cc-scope').value.trim()
    });
    const res = await fetch('/oauth/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: body.toString()
    });
    const data = await res.json();
    const out = document.getElementById('cc-output');
    out.style.display = 'block';
    out.textContent = JSON.stringify(data, null, 2);
    if (res.ok && data.access_token) {
      sessionStorage.setItem('iamsim_last_tokens', JSON.stringify(data));
      showToast('M2M token issued');
    }
  });

  if (simMode) {
    document.getElementById('btn-quick-mint').addEventListener('click', async () => {
      try {
        const uid = document.getElementById('quick-mint-user').value;
        const cid = document.getElementById('oauth-client-select').value;
        const scope = document.getElementById('oauth-scope-input').value.trim();
        const tok = await api('/sim/quick-token', {
          method: 'POST',
          body: JSON.stringify({ tenant_id: state.dir.tenantId, user_id: uid, client_id: cid, scope })
        });
        sessionStorage.setItem('iamsim_last_tokens', JSON.stringify(tok));
        document.getElementById('inspect-token-input').value = tok.access_token;
        showToast('Minted dev token');
        inspectToken();
      } catch (e) { showToast(e.message); }
    });

    document.getElementById('btn-switch-scenario').addEventListener('click', async () => {
      const id = document.getElementById('scenario-select').value;
      try {
        await api(`/sim/scenarios/${encodeURIComponent(id)}/load`, { method: 'POST' });
        showToast('Loaded scenario: ' + id);
        await refreshIAM();
      } catch (e) { showToast(e.message); }
    });

    document.getElementById('btn-save-scenario').addEventListener('click', async () => {
      try {
        const res = await api('/sim/scenarios/save', { method: 'POST' });
        showToast('Saved changes to ' + res.file);
        await refreshIAM();
      } catch (e) { showToast('Save failed: ' + e.message); }
    });

    document.getElementById('btn-reset-scenario').addEventListener('click', async () => {
      try {
        await api('/sim/reset', { method: 'POST' });
        state.mail.selectedMessageId = null;
        showToast('Simulator state reset');
        await Promise.all([refreshIAM(), refreshMail(true), refreshPortal()]);
      } catch (e) { showToast(e.message); }
    });

    document.getElementById('btn-rotate-key').addEventListener('click', async () => {
      try {
        const res = await api('/sim/keys/rotate', { method: 'POST' });
        showToast('Rotated JWKS key: ' + res.active_kid);
      } catch (e) { showToast(e.message); }
    });
  }

  // --- Initial Load & Gentle Background Refresh ---

  Promise.all([
    refreshIAM(),
    simMode ? refreshMail(true) : Promise.resolve(),
    simMode ? refreshPortal() : Promise.resolve(),
    simMode ? checkRelayStatus() : Promise.resolve()
  ]).then(() => {
    if (window.location.hash === '#inspector') {
      openInspector('tokens');
    }
  });

  if (simMode) {
    setInterval(() => {
      if (state.activeTab === 'mailboxes' && !modal.open) {
        refreshMail(true);
      }
    }, 4000);
    setInterval(checkRelayStatus, 15000);
  }
})();
