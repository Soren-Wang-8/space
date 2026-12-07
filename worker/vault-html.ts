export function escapeHtml(str: string): string {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export interface VaultEntry {
  id: string;
  title: string;
  kind: string;
  body: string;
  media_id: string | null;
  created_at: string;
}

export interface PasskeyRow {
  id: string;
  label: string;
  created_at: string;
}

const SHORT_MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

function formatHumanDate(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso.slice(0, 10);
  return `${d.getUTCDate()} ${SHORT_MONTHS[d.getUTCMonth()]} ${d.getUTCFullYear()}`;
}

export function renderVaultMainHtml(params: {
  bootstrapConsumed: boolean;
  entries: VaultEntry[];
  passkeys: PasskeyRow[];
}): string {
  const entriesHtml = params.entries.length
    ? params.entries
        .map((e) => {
          const mediaHtml = e.media_id
            ? `<figure class="vault-media"><img src="/api/private/media/${encodeURIComponent(e.media_id)}" alt="${escapeHtml(e.title)}" loading="lazy" /></figure>`
            : '';
          const bodyHtml = escapeHtml(e.body)
            .split(/\n{2,}/)
            .map((p) => `<p>${p.replace(/\n/g, '<br>')}</p>`)
            .join('');
          return `
            <li class="vault-entry" data-entry-id="${escapeHtml(e.id)}">
              <div class="vault-entry__meta">
                <time datetime="${escapeHtml(e.created_at)}">${escapeHtml(formatHumanDate(e.created_at))}</time>
                <span>${escapeHtml(e.kind)}</span>
              </div>
              <div class="vault-entry__main">
                <h2 class="vault-entry__title">${escapeHtml(e.title)}</h2>
                <div class="vault-entry__body">${bodyHtml}</div>
                ${mediaHtml}
                <div class="vault-entry__actions">
                  <button class="vault-text-action" type="button" data-delete-entry="${escapeHtml(e.id)}">Delete</button>
                </div>
              </div>
            </li>
          `;
        })
        .join('')
    : `<li class="vault-empty">Nothing written inside yet. Leave a note, letter, or photograph above.</li>`;

  const passkeysHtml = params.passkeys.length
    ? params.passkeys
        .map(
          (pk) => `
            <li class="vault-key-row">
              <span>${escapeHtml(pk.label)} · added ${escapeHtml(formatHumanDate(pk.created_at))}</span>
              <button class="vault-text-action" type="button" data-delete-passkey="${escapeHtml(pk.id)}">Remove</button>
            </li>
          `
        )
        .join('')
    : `<li class="vault-key-row"><span>No passkey bound yet.</span></li>`;

  const bootstrapNotice = !params.bootstrapConsumed
    ? `<p class="vault-notice" data-bootstrap-notice>
         Initial setup key active. Set your own passphrase or add a passkey below to retire the initial key permanently.
       </p>`
    : '';

  return `
    <main id="main">
      <section class="room-header room-header--ivory">
        <div class="container room-header__grid">
          <h1 class="room-header__title">Private</h1>
          <div class="vault-header-right">
            <p class="room-header__lead">Kept apart for yourself alone.</p>
            <div class="vault-top-actions">
              <button class="vault-text-action" type="button" aria-expanded="false" aria-controls="vault-security" data-toggle-security>Passkey &amp; passphrase</button>
              <button class="vault-text-action" type="button" data-logout>Lock door</button>
            </div>
          </div>
        </div>
      </section>

      <section class="section section--tight section--ivory">
        <div class="container vault-layout">
          ${bootstrapNotice}

          <section class="vault-security" id="vault-security" hidden>
            <div class="vault-security__grid">
              <div class="vault-security__col">
                <h2 class="vault-subhead">Device passkey</h2>
                <p class="vault-hint">Unlock with Face ID, Touch ID, Windows Hello, or a hardware key.</p>
                <div class="vault-inline-row">
                  <input class="vault-input" type="text" placeholder="Device label (e.g. MacBook)" maxlength="40" data-passkey-label />
                  <button class="btn btn--quiet" type="button" data-add-passkey>Add passkey</button>
                </div>
                <ul class="vault-key-list" data-passkey-list>${passkeysHtml}</ul>
                <p class="vault-status" aria-live="polite" data-passkey-status></p>
              </div>

              <form class="vault-security__col" data-change-passphrase novalidate>
                <h2 class="vault-subhead">Master passphrase</h2>
                <p class="vault-hint">At least 10 characters. Saving a new passphrase permanently retires the initial key.</p>
                <div class="vault-inline-row">
                  <input class="vault-input" type="password" minlength="10" autocomplete="new-password" placeholder="New passphrase" required data-new-passphrase />
                  <button class="btn btn--quiet" type="submit">Update key</button>
                </div>
                <p class="vault-status" aria-live="polite" data-passphrase-status></p>
              </form>
            </div>
          </section>

          <form class="vault-composer" data-vault-compose novalidate>
            <div class="vault-composer__top">
              <input class="vault-title-input" type="text" name="title" placeholder="Title" maxlength="120" required />
              <div class="vault-kinds" role="radiogroup" aria-label="Entry kind">
                <label class="vault-kind"><input type="radio" name="kind" value="Note" checked /><span>Note</span></label>
                <label class="vault-kind"><input type="radio" name="kind" value="Letter" /><span>Letter</span></label>
                <label class="vault-kind"><input type="radio" name="kind" value="Photo" /><span>Photo</span></label>
              </div>
            </div>
            <textarea class="vault-textarea" name="body" rows="4" placeholder="Write quietly..." required></textarea>
            <div class="vault-composer__foot">
              <label class="vault-file-label">
                <input class="visually-hidden" type="file" accept="image/jpeg,image/png,image/webp" data-photo-input />
                <span data-photo-label>Attach photograph</span>
              </label>
              <button class="btn" type="submit" data-save-entry>Save</button>
            </div>
            <p class="vault-status" aria-live="polite" data-compose-status></p>
          </form>

          <ul class="vault-list" data-vault-list>
            ${entriesHtml}
          </ul>
        </div>
      </section>
    </main>
  `;
}

export const VAULT_CLIENT_SCRIPT = `
<script>
(() => {
  const b64urlToBuf = (str) => {
    const pad = '='.repeat((4 - (str.length % 4)) % 4);
    const bin = atob((str + pad).replace(/-/g, '+').replace(/_/g, '/'));
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes.buffer;
  };
  const bufToB64url = (buf) => {
    const bytes = new Uint8Array(buf);
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/g, '');
  };

  /* Toggle security settings */
  const secBtn = document.querySelector('[data-toggle-security]');
  const secPanel = document.getElementById('vault-security');
  if (secBtn && secPanel) {
    secBtn.addEventListener('click', () => {
      const open = secBtn.getAttribute('aria-expanded') === 'true';
      secBtn.setAttribute('aria-expanded', String(!open));
      secPanel.hidden = open;
    });
  }

  /* Logout */
  document.querySelector('[data-logout]')?.addEventListener('click', async () => {
    await fetch('/api/private/logout', { method: 'POST', credentials: 'same-origin' });
    window.location.reload();
  });

  /* Compress image cleanly before upload so D1 handles photos fast */
  const fileInput = document.querySelector('[data-photo-input]');
  const fileLabel = document.querySelector('[data-photo-label]');
  let pendingImage = null;
  if (fileInput && fileLabel) {
    fileInput.addEventListener('change', async () => {
      const file = fileInput.files?.[0];
      if (!file) { pendingImage = null; fileLabel.textContent = 'Attach photograph'; return; }
      fileLabel.textContent = 'Preparing ' + file.name + '...';
      try {
        const bmp = await createImageBitmap(file);
        const maxSide = 1440;
        const scale = Math.min(1, maxSide / Math.max(bmp.width, bmp.height));
        const canvas = document.createElement('canvas');
        canvas.width = Math.max(1, Math.round(bmp.width * scale));
        canvas.height = Math.max(1, Math.round(bmp.height * scale));
        const ctx = canvas.getContext('2d');
        ctx.drawImage(bmp, 0, 0, canvas.width, canvas.height);
        const blob = await new Promise((res) => canvas.toBlob(res, 'image/jpeg', 0.82));
        if (!blob || blob.size > 1_400_000) throw new Error('Image too large after compression');
        pendingImage = { blob, name: file.name };
        fileLabel.textContent = file.name + ' (' + Math.round(blob.size / 1024) + ' KB)';
      } catch (err) {
        pendingImage = null;
        fileLabel.textContent = 'Could not read image';
      }
    });
  }

  /* Save new private entry */
  const composeForm = document.querySelector('[data-vault-compose]');
  const composeStatus = document.querySelector('[data-compose-status]');
  composeForm?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const title = composeForm.querySelector('[name="title"]').value.trim();
    const body = composeForm.querySelector('[name="body"]').value.trim();
    const kind = composeForm.querySelector('[name="kind"]:checked')?.value || 'Note';
    if (!title || !body) {
      composeStatus.textContent = 'Please add both a title and a note.';
      return;
    }
    const saveBtn = composeForm.querySelector('[data-save-entry]');
    saveBtn.disabled = true;
    saveBtn.setAttribute('aria-busy', 'true');
    composeStatus.textContent = 'Saving...';
    try {
      const fd = new FormData();
      fd.append('title', title);
      fd.append('kind', kind);
      fd.append('body', body);
      if (pendingImage) fd.append('photo', pendingImage.blob, 'photo.jpg');
      const res = await fetch('/api/private/entries', { method: 'POST', body: fd, credentials: 'same-origin' });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Could not save entry');
      window.location.reload();
    } catch (err) {
      composeStatus.textContent = err.message || 'Save failed.';
      saveBtn.disabled = false;
      saveBtn.removeAttribute('aria-busy');
    }
  });

  /* Two-step inline delete for entries */
  document.querySelectorAll('[data-delete-entry]').forEach((btn) => {
    let armed = false;
    btn.addEventListener('click', async () => {
      if (!armed) {
        armed = true;
        btn.textContent = 'Confirm delete';
        window.setTimeout(() => { armed = false; if (btn.isConnected) btn.textContent = 'Delete'; }, 4000);
        return;
      }
      const id = btn.dataset.deleteEntry;
      btn.disabled = true;
      const res = await fetch('/api/private/entries/' + encodeURIComponent(id), {
        method: 'DELETE',
        credentials: 'same-origin',
      });
      if (res.ok) btn.closest('[data-entry-id]')?.remove();
      else { btn.disabled = false; btn.textContent = 'Delete'; }
    });
  });

  /* Bind Passkey */
  const pkBtn = document.querySelector('[data-add-passkey]');
  const pkStatus = document.querySelector('[data-passkey-status]');
  pkBtn?.addEventListener('click', async () => {
    if (!window.PublicKeyCredential) {
      pkStatus.textContent = 'Passkeys are not supported in this browser.';
      return;
    }
    pkBtn.disabled = true;
    pkStatus.textContent = 'Waiting for device prompt...';
    try {
      const label = document.querySelector('[data-passkey-label]')?.value.trim() || 'Personal device';
      const optRes = await fetch('/api/private/passkey/register-options', { method: 'POST', credentials: 'same-origin' });
      const opts = await optRes.json();
      if (!optRes.ok) throw new Error(opts.error || 'Could not start registration');
      opts.challenge = b64urlToBuf(opts.challenge);
      opts.user.id = b64urlToBuf(opts.user.id);
      if (opts.excludeCredentials) {
        opts.excludeCredentials = opts.excludeCredentials.map((c) => ({ ...c, id: b64urlToBuf(c.id) }));
      }
      const cred = await navigator.credentials.create({ publicKey: opts });
      if (!cred) throw new Error('Cancelled');
      const verRes = await fetch('/api/private/passkey/register-verify', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          label,
          id: cred.id,
          clientDataJSON: bufToB64url(cred.response.clientDataJSON),
          attestationObject: bufToB64url(cred.response.attestationObject),
        }),
      });
      const verData = await verRes.json();
      if (!verRes.ok) throw new Error(verData.error || 'Verification failed');
      window.location.reload();
    } catch (err) {
      pkStatus.textContent = err.message || 'Passkey registration cancelled.';
      pkBtn.disabled = false;
    }
  });

  /* Remove passkey */
  document.querySelectorAll('[data-delete-passkey]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const id = btn.dataset.deletePasskey;
      const res = await fetch('/api/private/passkey/' + encodeURIComponent(id), {
        method: 'DELETE',
        credentials: 'same-origin',
      });
      if (res.ok) btn.closest('li')?.remove();
    });
  });

  /* Update passphrase */
  const passForm = document.querySelector('[data-change-passphrase]');
  const passStatus = document.querySelector('[data-passphrase-status]');
  passForm?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const input = passForm.querySelector('[data-new-passphrase]');
    const nextPass = input.value;
    if (nextPass.length < 10) {
      passStatus.textContent = 'Use at least 10 characters.';
      input.focus();
      return;
    }
    passStatus.textContent = 'Updating...';
    const res = await fetch('/api/private/passphrase', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ passphrase: nextPass }),
    });
    const data = await res.json();
    if (res.ok) {
      input.value = '';
      passStatus.textContent = 'Personal passphrase saved. The initial setup key is retired.';
      document.querySelector('[data-bootstrap-notice]')?.remove();
    } else {
      passStatus.textContent = data.error || 'Could not update passphrase.';
    }
  });
})();
</script>
`;
