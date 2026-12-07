const enc = new TextEncoder();
const dec = new TextDecoder();

export function b64urlEncode(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function b64urlDecode(str: string): Uint8Array {
  const pad = '='.repeat((4 - (str.length % 4)) % 4);
  const b64 = (str + pad).replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

export async function sha256(data: Uint8Array | string): Promise<Uint8Array> {
  const bytes = typeof data === 'string' ? enc.encode(data) : data;
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return new Uint8Array(digest);
}

export async function hashIp(ip: string, secret: string): Promise<string> {
  const digest = await sha256(`${secret}:${ip}`);
  return b64urlEncode(digest).slice(0, 32);
}

const PBKDF2_ITERATIONS = 100_000;

export async function hashPassphrase(passphrase: string): Promise<string> {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey('raw', enc.encode(passphrase), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations: PBKDF2_ITERATIONS },
    key,
    256
  );
  return `pbkdf2_sha256$${PBKDF2_ITERATIONS}$${b64urlEncode(salt)}$${b64urlEncode(new Uint8Array(bits))}`;
}

export async function verifyPassphrase(passphrase: string, stored: string): Promise<boolean> {
  const parts = stored.split('$');
  if (parts.length !== 4 || parts[0] !== 'pbkdf2_sha256') return false;
  const iterations = Number(parts[1]);
  if (!Number.isFinite(iterations) || iterations < 10_000 || iterations > 100_000) return false;
  const salt = b64urlDecode(parts[2]);
  const expected = b64urlDecode(parts[3]);
  const key = await crypto.subtle.importKey('raw', enc.encode(passphrase), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations },
    key,
    expected.length * 8
  );
  return constantTimeEqual(new Uint8Array(bits), expected);
}

export interface SessionPayload {
  sub: string;
  iat: number;
  exp: number;
  jti: string;
}

async function importHmacKey(secret: string): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign', 'verify']
  );
}

export async function signSession(secret: string, ttlSeconds = 60 * 60 * 24 * 7): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  const payload: SessionPayload = {
    sub: 'soren',
    iat: now,
    exp: now + ttlSeconds,
    jti: b64urlEncode(crypto.getRandomValues(new Uint8Array(12))),
  };
  const body = b64urlEncode(enc.encode(JSON.stringify(payload)));
  const key = await importHmacKey(secret);
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', key, enc.encode(body)));
  return `${body}.${b64urlEncode(sig)}`;
}

export async function verifySession(token: string | undefined, secret: string): Promise<SessionPayload | null> {
  if (!token || !secret) return null;
  const dot = token.indexOf('.');
  if (dot <= 0) return null;
  const body = token.slice(0, dot);
  const sigStr = token.slice(dot + 1);
  if (!body || !sigStr) return null;
  try {
    const key = await importHmacKey(secret);
    const sigBytes = b64urlDecode(sigStr);
    const ok = await crypto.subtle.verify('HMAC', key, sigBytes, enc.encode(body));
    if (!ok) return null;
    const payload = JSON.parse(dec.decode(b64urlDecode(body))) as SessionPayload;
    const now = Math.floor(Date.now() / 1000);
    if (payload.sub !== 'soren' || typeof payload.exp !== 'number' || payload.exp <= now) {
      return null;
    }
    return payload;
  } catch {
    return null;
  }
}

/* Minimal CBOR decoder for WebAuthn attestationObject & COSE public keys */
function decodeCbor(bytes: Uint8Array, offset = 0): { value: unknown; next: number } {
  const head = bytes[offset];
  const major = head >> 5;
  const add = head & 0x1f;
  let pos = offset + 1;

  const readUint = (): number => {
    if (add < 24) return add;
    if (add === 24) {
      const v = bytes[pos];
      pos += 1;
      return v;
    }
    if (add === 25) {
      const v = (bytes[pos] << 8) | bytes[pos + 1];
      pos += 2;
      return v;
    }
    if (add === 26) {
      const v = ((bytes[pos] << 24) >>> 0) + (bytes[pos + 1] << 16) + (bytes[pos + 2] << 8) + bytes[pos + 3];
      pos += 4;
      return v;
    }
    throw new Error('Unsupported CBOR integer width');
  };

  if (major === 0) return { value: readUint(), next: pos };
  if (major === 1) return { value: -1 - readUint(), next: pos };
  if (major === 2) {
    const len = readUint();
    return { value: bytes.slice(pos, pos + len), next: pos + len };
  }
  if (major === 3) {
    const len = readUint();
    return { value: dec.decode(bytes.slice(pos, pos + len)), next: pos + len };
  }
  if (major === 4) {
    const len = readUint();
    const arr: unknown[] = [];
    for (let i = 0; i < len; i++) {
      const item = decodeCbor(bytes, pos);
      arr.push(item.value);
      pos = item.next;
    }
    return { value: arr, next: pos };
  }
  if (major === 5) {
    const len = readUint();
    const map = new Map<string | number, unknown>();
    for (let i = 0; i < len; i++) {
      const k = decodeCbor(bytes, pos);
      const v = decodeCbor(bytes, k.next);
      map.set(k.value as string | number, v.value);
      pos = v.next;
    }
    return { value: map, next: pos };
  }
  if (major === 7) {
    if (add === 20) return { value: false, next: pos };
    if (add === 21) return { value: true, next: pos };
    if (add === 22) return { value: null, next: pos };
  }
  throw new Error(`Unsupported CBOR major type ${major}`);
}

export interface ParsedAttestation {
  rpIdHash: Uint8Array;
  flags: number;
  signCount: number;
  credentialId: string;
  alg: number;
  publicKeyJwk: JsonWebKey;
}

export function parseAttestationObject(attObjB64Url: string): ParsedAttestation {
  const attBytes = b64urlDecode(attObjB64Url);
  const decoded = decodeCbor(attBytes, 0).value as Map<string, unknown>;
  const authData = decoded.get('authData');
  if (!(authData instanceof Uint8Array) || authData.length < 55) {
    throw new Error('Invalid authData');
  }
  const rpIdHash = authData.slice(0, 32);
  const flags = authData[32];
  const signCount =
    ((authData[33] << 24) >>> 0) + (authData[34] << 16) + (authData[35] << 8) + authData[36];
  if ((flags & 0x40) === 0) {
    throw new Error('Missing attested credential data');
  }
  const credIdLen = (authData[53] << 8) | authData[54];
  const credIdBytes = authData.slice(55, 55 + credIdLen);
  const coseBytes = authData.slice(55 + credIdLen);
  const coseMap = decodeCbor(coseBytes, 0).value as Map<number, unknown>;

  const kty = coseMap.get(1);
  const alg = coseMap.get(3);
  if (kty === 2 && alg === -7) {
    const crv = coseMap.get(-1);
    const x = coseMap.get(-2);
    const y = coseMap.get(-3);
    if (crv !== 1 || !(x instanceof Uint8Array) || !(y instanceof Uint8Array)) {
      throw new Error('Unsupported EC2 curve or key parameters');
    }
    return {
      rpIdHash,
      flags,
      signCount,
      credentialId: b64urlEncode(credIdBytes),
      alg: -7,
      publicKeyJwk: {
        kty: 'EC',
        crv: 'P-256',
        x: b64urlEncode(x),
        y: b64urlEncode(y),
        ext: true,
      },
    };
  }
  if (kty === 3 && alg === -257) {
    const n = coseMap.get(-1);
    const e = coseMap.get(-2);
    if (!(n instanceof Uint8Array) || !(e instanceof Uint8Array)) {
      throw new Error('Invalid RSA COSE key');
    }
    return {
      rpIdHash,
      flags,
      signCount,
      credentialId: b64urlEncode(credIdBytes),
      alg: -257,
      publicKeyJwk: {
        kty: 'RSA',
        n: b64urlEncode(n),
        e: b64urlEncode(e),
        ext: true,
      },
    };
  }
  throw new Error(`Unsupported WebAuthn algorithm ${String(alg)}`);
}

/* Convert ASN.1 DER ECDSA signature into raw 64-byte IEEE P1363 (r || s) for WebCrypto */
function derToP1363(der: Uint8Array): Uint8Array {
  if (der[0] !== 0x30) throw new Error('Invalid DER signature');
  let offset = 2;
  if (der[1] & 0x80) offset = 2 + (der[1] & 0x7f);
  if (der[offset] !== 0x02) throw new Error('Invalid DER R tag');
  const rLen = der[offset + 1];
  const rBytes = der.slice(offset + 2, offset + 2 + rLen);
  offset = offset + 2 + rLen;
  if (der[offset] !== 0x02) throw new Error('Invalid DER S tag');
  const sLen = der[offset + 1];
  const sBytes = der.slice(offset + 2, offset + 2 + sLen);

  const fit32 = (src: Uint8Array): Uint8Array => {
    const out = new Uint8Array(32);
    const trimmed = src.length > 32 ? src.slice(src.length - 32) : src;
    out.set(trimmed, 32 - trimmed.length);
    return out;
  };
  const out = new Uint8Array(64);
  out.set(fit32(rBytes), 0);
  out.set(fit32(sBytes), 32);
  return out;
}

export async function verifyAssertionSignature(params: {
  alg: number;
  publicKeyJwk: JsonWebKey;
  authenticatorData: Uint8Array;
  clientDataJson: Uint8Array;
  signature: Uint8Array;
}): Promise<boolean> {
  const clientHash = await sha256(params.clientDataJson);
  const signedData = new Uint8Array(params.authenticatorData.length + clientHash.length);
  signedData.set(params.authenticatorData, 0);
  signedData.set(clientHash, params.authenticatorData.length);

  if (params.alg === -7) {
    const key = await crypto.subtle.importKey(
      'jwk',
      params.publicKeyJwk,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify']
    );
    const p1363 = derToP1363(params.signature);
    return crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, p1363, signedData);
  }
  if (params.alg === -257) {
    const key = await crypto.subtle.importKey(
      'jwk',
      params.publicKeyJwk,
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
      false,
      ['verify']
    );
    return crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, params.signature, signedData);
  }
  return false;
}
