import {
  b64urlDecode,
  b64urlEncode,
  hashIp,
  hashPassphrase,
  parseAttestationObject,
  sha256,
  signSession,
  verifyAssertionSignature,
  verifyPassphrase,
  verifySession,
} from './crypto';
import {
  renderVaultMainHtml,
  VAULT_CLIENT_SCRIPT,
  type PasskeyRow,
  type VaultEntry,
} from './vault-html';

export interface Env {
  ASSETS: Fetcher;
  DB: D1Database;
  SESSION_SECRET: string;
  PRIVATE_BOOTSTRAP_HASH: string;
}

const SESSION_COOKIE = 'soren_private_session';
const ALLOWED_IMAGE_TYPES = new Set(['image/jpeg', 'image/png', 'image/webp']);
const ALLOWED_KINDS = new Set(['Note', 'Letter', 'Photo']);

function securityHeaders(contentType?: string): Record<string, string> {
  const headers: Record<string, string> = {
    'Cache-Control': 'no-store, no-cache, must-revalidate, private',
    'X-Robots-Tag': 'noindex, nofollow',
    'X-Frame-Options': 'DENY',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
  };
  if (contentType) headers['Content-Type'] = contentType;
  return headers;
}

function json(data: unknown, status = 200, extraHeaders: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      ...securityHeaders('application/json; charset=utf-8'),
      ...extraHeaders,
    },
  });
}

function parseCookies(header: string | null): Record<string, string> {
  if (!header) return {};
  const out: Record<string, string> = {};
  for (const part of header.split(';')) {
    const eq = part.indexOf('=');
    if (eq > 0) {
      const k = part.slice(0, eq).trim();
      const v = part.slice(eq + 1).trim();
      out[k] = decodeURIComponent(v);
    }
  }
  return out;
}

function buildSessionCookie(token: string, url: URL, maxAgeSeconds = 60 * 60 * 24 * 7): string {
  const secure = url.protocol === 'https:' ? '; Secure' : '';
  return `${SESSION_COOKIE}=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAgeSeconds}${secure}`;
}

function sameOriginCheck(request: Request, url: URL): boolean {
  const origin = request.headers.get('Origin');
  if (origin && origin !== url.origin) return false;
  const fetchSite = request.headers.get('Sec-Fetch-Site');
  if (fetchSite && fetchSite !== 'same-origin' && fetchSite !== 'none') return false;
  return true;
}

async function getClientIpHash(request: Request, env: Env): Promise<string> {
  const ip = request.headers.get('CF-Connecting-IP') || 'local';
  return hashIp(ip, env.SESSION_SECRET);
}

async function checkRateLimit(env: Env, ipHash: string): Promise<{ blocked: boolean; retryAfter: number }> {
  const now = Math.floor(Date.now() / 1000);
  const row = await env.DB.prepare('SELECT failures, window_start, locked_until FROM auth_attempts WHERE ip_hash = ?')
    .bind(ipHash)
    .first<{ failures: number; window_start: number; locked_until: number }>();
  if (row && row.locked_until > now) {
    return { blocked: true, retryAfter: row.locked_until - now };
  }
  return { blocked: false, retryAfter: 0 };
}

async function recordAuthFailure(env: Env, ipHash: string): Promise<void> {
  const now = Math.floor(Date.now() / 1000);
  const row = await env.DB.prepare('SELECT failures, window_start FROM auth_attempts WHERE ip_hash = ?')
    .bind(ipHash)
    .first<{ failures: number; window_start: number }>();

  const withinWindow = row && now - row.window_start < 15 * 60;
  const failures = withinWindow ? row.failures + 1 : 1;
  const windowStart = withinWindow ? row.window_start : now;
  const lockedUntil = failures >= 6 ? now + 15 * 60 : 0;

  await env.DB.prepare(
    `INSERT INTO auth_attempts (ip_hash, failures, window_start, locked_until)
     VALUES (?, ?, ?, ?)
     ON CONFLICT(ip_hash) DO UPDATE SET failures = excluded.failures, window_start = excluded.window_start, locked_until = excluded.locked_until`
  )
    .bind(ipHash, failures, windowStart, lockedUntil)
    .run();
}

async function clearAuthFailures(env: Env, ipHash: string): Promise<void> {
  await env.DB.prepare('DELETE FROM auth_attempts WHERE ip_hash = ?').bind(ipHash).run();
}

async function getOwnerConfig(env: Env): Promise<{ passphrase_hash: string | null; bootstrap_consumed: number }> {
  const row = await env.DB.prepare('SELECT passphrase_hash, bootstrap_consumed FROM owner_config WHERE id = 1')
    .first<{ passphrase_hash: string | null; bootstrap_consumed: number }>();
  return row ?? { passphrase_hash: null, bootstrap_consumed: 0 };
}

async function requireAuth(request: Request, env: Env) {
  const cookies = parseCookies(request.headers.get('Cookie'));
  return verifySession(cookies[SESSION_COOKIE], env.SESSION_SECRET);
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;

    /* Protect mutating requests against cross-site request forgery */
    if (request.method !== 'GET' && request.method !== 'HEAD' && !sameOriginCheck(request, url)) {
      return json({ error: 'Cross-origin request rejected.' }, 403);
    }

    /* 1. Private Room HTML Boundary (/private or /private/) */
    if (path === '/private' || path === '/private/') {
      if (request.method !== 'GET' && request.method !== 'HEAD') {
        return new Response('Method Not Allowed', { status: 405, headers: securityHeaders() });
      }
      const session = await requireAuth(request, env);
      const assetRes = await env.ASSETS.fetch(new Request(new URL('/private/', url.origin), { headers: request.headers }));
      const shellHtml = await assetRes.text();

      if (!session) {
        return new Response(shellHtml, {
          status: 200,
          headers: securityHeaders('text/html; charset=utf-8'),
        });
      }

      const [cfg, entriesRes, passkeysRes] = await Promise.all([
        getOwnerConfig(env),
        env.DB.prepare(
          'SELECT id, title, kind, body, media_id, created_at FROM private_entries ORDER BY created_at DESC'
        ).all<VaultEntry>(),
        env.DB.prepare('SELECT id, label, created_at FROM passkeys ORDER BY created_at DESC').all<PasskeyRow>(),
      ]);

      const vaultMain = renderVaultMainHtml({
        bootstrapConsumed: cfg.bootstrap_consumed === 1,
        entries: entriesRes.results ?? [],
        passkeys: passkeysRes.results ?? [],
      });

      const replaced = shellHtml
        .replace(/<main id="main">[\s\S]*?<\/main>/, vaultMain)
        .replace('</body>', `${VAULT_CLIENT_SCRIPT}</body>`);

      return new Response(replaced, {
        status: 200,
        headers: securityHeaders('text/html; charset=utf-8'),
      });
    }

    /* 2. Passphrase Login */
    if (path === '/api/private/login' && request.method === 'POST') {
      const ipHash = await getClientIpHash(request, env);
      const rl = await checkRateLimit(env, ipHash);
      if (rl.blocked) {
        return json({ error: `Too many attempts. Wait ${Math.ceil(rl.retryAfter / 60)} minutes.` }, 429, {
          'Retry-After': String(rl.retryAfter),
        });
      }

      let body: { passphrase?: string };
      try {
        body = (await request.json()) as { passphrase?: string };
      } catch {
        return json({ error: 'Invalid request.' }, 400);
      }

      const passphrase = typeof body.passphrase === 'string' ? body.passphrase : '';
      if (!passphrase) {
        return json({ error: 'Enter your passphrase.' }, 400);
      }

      const cfg = await getOwnerConfig(env);
      const activeHash =
        cfg.bootstrap_consumed === 1 ? cfg.passphrase_hash : cfg.passphrase_hash || env.PRIVATE_BOOTSTRAP_HASH;

      const valid = activeHash ? await verifyPassphrase(passphrase, activeHash) : false;
      if (!valid) {
        await recordAuthFailure(env, ipHash);
        return json({ error: 'Incorrect passphrase.' }, 401);
      }

      await clearAuthFailures(env, ipHash);
      const token = await signSession(env.SESSION_SECRET);
      return json(
        { ok: true },
        200,
        { 'Set-Cookie': buildSessionCookie(token, url) }
      );
    }

    /* 3. Passkey Login Options (public, rate-limited) */
    if (path === '/api/private/passkey/login-options' && request.method === 'POST') {
      const ipHash = await getClientIpHash(request, env);
      const rl = await checkRateLimit(env, ipHash);
      if (rl.blocked) {
        return json({ error: 'Too many attempts. Wait before trying again.' }, 429);
      }
      const pkCount = await env.DB.prepare('SELECT COUNT(*) as c FROM passkeys').first<{ c: number }>();
      if (!pkCount || pkCount.c === 0) {
        return json({ error: 'No passkey is bound yet. Unlock with your passphrase first.' }, 400);
      }

      const challenge = b64urlEncode(crypto.getRandomValues(new Uint8Array(32)));
      const expiresAt = Math.floor(Date.now() / 1000) + 300;
      await env.DB.prepare('INSERT INTO auth_challenges (challenge, kind, expires_at) VALUES (?, ?, ?)')
        .bind(challenge, 'login', expiresAt)
        .run();

      return json({
        challenge,
        rpId: url.hostname,
        timeout: 60000,
        userVerification: 'required',
      });
    }

    /* 4. Passkey Login Verify */
    if (path === '/api/private/passkey/login-verify' && request.method === 'POST') {
      const ipHash = await getClientIpHash(request, env);
      const rl = await checkRateLimit(env, ipHash);
      if (rl.blocked) {
        return json({ error: 'Too many attempts. Wait before trying again.' }, 429);
      }

      let payload: {
        id?: string;
        clientDataJSON?: string;
        authenticatorData?: string;
        signature?: string;
      };
      try {
        payload = (await request.json()) as typeof payload;
      } catch {
        return json({ error: 'Invalid request.' }, 400);
      }

      if (!payload.id || !payload.clientDataJSON || !payload.authenticatorData || !payload.signature) {
        return json({ error: 'Incomplete passkey response.' }, 400);
      }

      const clientBytes = b64urlDecode(payload.clientDataJSON);
      let clientData: { type?: string; challenge?: string; origin?: string };
      try {
        clientData = JSON.parse(new TextDecoder().decode(clientBytes)) as typeof clientData;
      } catch {
        return json({ error: 'Malformed clientDataJSON.' }, 400);
      }

      if (clientData.type !== 'webauthn.get' || clientData.origin !== url.origin || !clientData.challenge) {
        await recordAuthFailure(env, ipHash);
        return json({ error: 'Origin or challenge mismatch.' }, 401);
      }

      const now = Math.floor(Date.now() / 1000);
      const chRow = await env.DB.prepare('SELECT expires_at FROM auth_challenges WHERE challenge = ? AND kind = ?')
        .bind(clientData.challenge, 'login')
        .first<{ expires_at: number }>();
      await env.DB.prepare('DELETE FROM auth_challenges WHERE challenge = ?').bind(clientData.challenge).run();
      if (!chRow || chRow.expires_at < now) {
        await recordAuthFailure(env, ipHash);
        return json({ error: 'Passkey challenge expired.' }, 401);
      }

      const pk = await env.DB.prepare('SELECT public_key_jwk, alg, sign_count FROM passkeys WHERE id = ?')
        .bind(payload.id)
        .first<{ public_key_jwk: string; alg: number; sign_count: number }>();
      if (!pk) {
        await recordAuthFailure(env, ipHash);
        return json({ error: 'Unrecognized passkey.' }, 401);
      }

      const authData = b64urlDecode(payload.authenticatorData);
      if (authData.length < 37) {
        return json({ error: 'Invalid authenticatorData.' }, 400);
      }
      const expectedRpHash = await sha256(url.hostname);
      const actualRpHash = authData.slice(0, 32);
      if (expectedRpHash.some((b, i) => b !== actualRpHash[i])) {
        await recordAuthFailure(env, ipHash);
        return json({ error: 'RP ID mismatch.' }, 401);
      }
      const flags = authData[32];
      if ((flags & 0x01) === 0 || (flags & 0x04) === 0) {
        await recordAuthFailure(env, ipHash);
        return json({ error: 'User verification is required.' }, 401);
      }

      const sigValid = await verifyAssertionSignature({
        alg: pk.alg,
        publicKeyJwk: JSON.parse(pk.public_key_jwk) as JsonWebKey,
        authenticatorData: authData,
        clientDataJson: clientBytes,
        signature: b64urlDecode(payload.signature),
      });

      if (!sigValid) {
        await recordAuthFailure(env, ipHash);
        return json({ error: 'Invalid passkey signature.' }, 401);
      }

      const newCount =
        ((authData[33] << 24) >>> 0) + (authData[34] << 16) + (authData[35] << 8) + authData[36];
      if (newCount > 0 && pk.sign_count > 0 && newCount <= pk.sign_count) {
        return json({ error: 'Passkey counter anomaly detected.' }, 401);
      }
      if (newCount > 0) {
        await env.DB.prepare('UPDATE passkeys SET sign_count = ? WHERE id = ?').bind(newCount, payload.id).run();
      }

      await clearAuthFailures(env, ipHash);
      const token = await signSession(env.SESSION_SECRET);
      return json({ ok: true }, 200, { 'Set-Cookie': buildSessionCookie(token, url) });
    }

    /* 5. Logout */
    if (path === '/api/private/logout' && request.method === 'POST') {
      return json({ ok: true }, 200, { 'Set-Cookie': buildSessionCookie('', url, 0) });
    }

    /* All endpoints below require a verified server session */
    const session = await requireAuth(request, env);
    if (!session) {
      return json({ error: 'Unauthorized.' }, 401);
    }

    /* 6. Passkey Registration Options (Authenticated) */
    if (path === '/api/private/passkey/register-options' && request.method === 'POST') {
      const challenge = b64urlEncode(crypto.getRandomValues(new Uint8Array(32)));
      const expiresAt = Math.floor(Date.now() / 1000) + 300;
      await env.DB.prepare('INSERT INTO auth_challenges (challenge, kind, expires_at) VALUES (?, ?, ?)')
        .bind(challenge, 'register', expiresAt)
        .run();

      const existing = await env.DB.prepare('SELECT id FROM passkeys').all<{ id: string }>();
      const userId = b64urlEncode(new TextEncoder().encode('soren-owner'));

      return json({
        challenge,
        rp: { name: 'Soren Wang Private Space', id: url.hostname },
        user: { id: userId, name: 'soren', displayName: 'Soren Wang' },
        pubKeyCredParams: [
          { type: 'public-key', alg: -7 },
          { type: 'public-key', alg: -257 },
        ],
        authenticatorSelection: {
          residentKey: 'required',
          requireResidentKey: true,
          userVerification: 'required',
        },
        timeout: 60000,
        excludeCredentials: (existing.results ?? []).map((r) => ({ type: 'public-key', id: r.id })),
      });
    }

    /* 7. Passkey Registration Verify (Authenticated) */
    if (path === '/api/private/passkey/register-verify' && request.method === 'POST') {
      let payload: {
        label?: string;
        id?: string;
        clientDataJSON?: string;
        attestationObject?: string;
      };
      try {
        payload = (await request.json()) as typeof payload;
      } catch {
        return json({ error: 'Invalid payload.' }, 400);
      }

      if (!payload.clientDataJSON || !payload.attestationObject) {
        return json({ error: 'Missing attestation data.' }, 400);
      }

      const clientBytes = b64urlDecode(payload.clientDataJSON);
      const clientData = JSON.parse(new TextDecoder().decode(clientBytes)) as {
        type?: string;
        challenge?: string;
        origin?: string;
      };
      if (clientData.type !== 'webauthn.create' || clientData.origin !== url.origin || !clientData.challenge) {
        return json({ error: 'Invalid registration origin or challenge.' }, 400);
      }

      const now = Math.floor(Date.now() / 1000);
      const chRow = await env.DB.prepare('SELECT expires_at FROM auth_challenges WHERE challenge = ? AND kind = ?')
        .bind(clientData.challenge, 'register')
        .first<{ expires_at: number }>();
      await env.DB.prepare('DELETE FROM auth_challenges WHERE challenge = ?').bind(clientData.challenge).run();
      if (!chRow || chRow.expires_at < now) {
        return json({ error: 'Registration challenge expired.' }, 400);
      }

      const parsed = parseAttestationObject(payload.attestationObject);
      const expectedRpHash = await sha256(url.hostname);
      if (expectedRpHash.some((b, i) => b !== parsed.rpIdHash[i])) {
        return json({ error: 'RP ID mismatch.' }, 400);
      }
      if ((parsed.flags & 0x01) === 0 || (parsed.flags & 0x04) === 0) {
        return json({ error: 'Device user verification is required.' }, 400);
      }

      const label = (payload.label || 'Personal device').slice(0, 40);
      const createdAt = new Date().toISOString();
      await env.DB.prepare(
        'INSERT INTO passkeys (id, label, public_key_jwk, alg, sign_count, created_at) VALUES (?, ?, ?, ?, ?, ?)'
      )
        .bind(parsed.credentialId, label, JSON.stringify(parsed.publicKeyJwk), parsed.alg, parsed.signCount, createdAt)
        .run();

      return json({ ok: true });
    }

    /* 8. Delete Passkey (Authenticated) */
    if (path.startsWith('/api/private/passkey/') && request.method === 'DELETE') {
      const id = decodeURIComponent(path.slice('/api/private/passkey/'.length));
      await env.DB.prepare('DELETE FROM passkeys WHERE id = ?').bind(id).run();
      return json({ ok: true });
    }

    /* 9. Update Master Passphrase & Retire Initial Bootstrap Key */
    if (path === '/api/private/passphrase' && request.method === 'POST') {
      const body = (await request.json()) as { passphrase?: string };
      const nextPass = typeof body.passphrase === 'string' ? body.passphrase : '';
      if (nextPass.length < 10 || nextPass.length > 128) {
        return json({ error: 'Passphrase must be between 10 and 128 characters.' }, 400);
      }
      const nextHash = await hashPassphrase(nextPass);
      const nowIso = new Date().toISOString();
      await env.DB.prepare(
        `INSERT INTO owner_config (id, passphrase_hash, bootstrap_consumed, updated_at)
         VALUES (1, ?, 1, ?)
         ON CONFLICT(id) DO UPDATE SET passphrase_hash = excluded.passphrase_hash, bootstrap_consumed = 1, updated_at = excluded.updated_at`
      )
        .bind(nextHash, nowIso)
        .run();
      return json({ ok: true });
    }

    /* 10. Create Private Entry + Optional Photograph */
    if (path === '/api/private/entries' && request.method === 'POST') {
      const form = await request.formData();
      const title = String(form.get('title') || '').trim().slice(0, 120);
      const kind = String(form.get('kind') || 'Note');
      const bodyText = String(form.get('body') || '').trim().slice(0, 40_000);
      const photo = form.get('photo');

      if (!title || !bodyText || !ALLOWED_KINDS.has(kind)) {
        return json({ error: 'Title, kind, and body are required.' }, 400);
      }

      const nowIso = new Date().toISOString();
      const entryId = crypto.randomUUID();
      let mediaId: string | null = null;

      if (photo && photo instanceof File && photo.size > 0) {
        if (!ALLOWED_IMAGE_TYPES.has(photo.type)) {
          return json({ error: 'Only JPEG, PNG, or WebP images are accepted.' }, 400);
        }
        if (photo.size > 1_500_000) {
          return json({ error: 'Photograph must be under 1.5 MB.' }, 400);
        }
        mediaId = crypto.randomUUID();
        const bytes = new Uint8Array(await photo.arrayBuffer());
        await env.DB.prepare(
          'INSERT INTO private_media (id, mime_type, size_bytes, data, created_at) VALUES (?, ?, ?, ?, ?)'
        )
          .bind(mediaId, photo.type, bytes.byteLength, bytes, nowIso)
          .run();
      }

      await env.DB.prepare(
        'INSERT INTO private_entries (id, title, kind, body, media_id, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)'
      )
        .bind(entryId, title, kind, bodyText, mediaId, nowIso, nowIso)
        .run();

      return json({ ok: true, id: entryId });
    }

    /* 11. List Private Entries (Authenticated API) */
    if (path === '/api/private/entries' && request.method === 'GET') {
      const res = await env.DB.prepare(
        'SELECT id, title, kind, body, media_id, created_at FROM private_entries ORDER BY created_at DESC'
      ).all<VaultEntry>();
      return json({ entries: res.results ?? [] });
    }

    /* 12. Delete Private Entry + Attached Photo */
    if (path.startsWith('/api/private/entries/') && request.method === 'DELETE') {
      const entryId = decodeURIComponent(path.slice('/api/private/entries/'.length));
      const existing = await env.DB.prepare('SELECT media_id FROM private_entries WHERE id = ?')
        .bind(entryId)
        .first<{ media_id: string | null }>();
      await env.DB.prepare('DELETE FROM private_entries WHERE id = ?').bind(entryId).run();
      if (existing?.media_id) {
        await env.DB.prepare('DELETE FROM private_media WHERE id = ?').bind(existing.media_id).run();
      }
      return json({ ok: true });
    }

    /* 13. Serve Private Photograph (Authenticated Only) */
    if (path.startsWith('/api/private/media/') && request.method === 'GET') {
      const mediaId = decodeURIComponent(path.slice('/api/private/media/'.length));
      const row = await env.DB.prepare('SELECT mime_type, data FROM private_media WHERE id = ?')
        .bind(mediaId)
        .first<{ mime_type: string; data: ArrayBuffer | number[] }>();
      if (!row || !ALLOWED_IMAGE_TYPES.has(row.mime_type)) {
        return new Response('Not Found', { status: 404, headers: securityHeaders() });
      }
      const bytes = row.data instanceof ArrayBuffer ? new Uint8Array(row.data) : new Uint8Array(row.data);
      return new Response(bytes, {
        status: 200,
        headers: securityHeaders(row.mime_type),
      });
    }

    /* Fallback to static assets */
    return env.ASSETS.fetch(request);
  },
};
