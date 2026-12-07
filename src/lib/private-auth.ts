/**
 * Server-side boundary scaffold for /private.
 *
 * Security invariants:
 * 1. Never store private documents or images inside public/ or static bundles.
 * 2. Never validate secrets inside client-side JavaScript.
 * 3. When deploying with Cloudflare Pages Functions / Astro SSR + Cloudflare Access,
 *    verify the signed `Cf-Access-Jwt-Assertion` token against your team's JWKS endpoint
 *    before querying private R2 / D1 storage.
 */

export interface PrivateAccessState {
  configured: boolean;
  provider: 'cloudflare-access' | 'unconfigured';
  message: string;
}

export function getPrivateAccessState(): PrivateAccessState {
  return {
    configured: false,
    provider: 'unconfigured',
    message:
      'No authentication gateway is connected in this local static build. Private records remain outside this repository until Cloudflare Access and private storage are attached.',
  };
}
