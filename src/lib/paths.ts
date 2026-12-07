/**
 * Prefix internal paths with Astro's configured `BASE_URL` so the same
 * codebase builds cleanly for both root domains (Cloudflare Workers) and
 * GitHub Pages repository subpaths (e.g. `/Soren-digit-space/`).
 */
export function withBase(path: string): string {
  const base = import.meta.env.BASE_URL.replace(/\/+$/, '');
  const normalized = path.startsWith('/') ? path : `/${path}`;
  if (!base || base === '/') return normalized;
  return normalized === '/' ? `${base}/` : `${base}${normalized}`;
}

export const PRIMARY_SITE_URL = 'https://space.sorenwang.workers.dev';
export const IS_STATIC_MIRROR = import.meta.env.PUBLIC_MIRROR_MODE === 'static';
