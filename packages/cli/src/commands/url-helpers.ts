/**
 * Helper functions to normalize server URLs and manage server-scoped keyring account keys.
 */

function stripTrailingSlashes(value: string): string {
  let end = value.length;
  while (end > 0 && value.charCodeAt(end - 1) === 47) {
    end -= 1;
  }
  return end === value.length ? value : value.slice(0, end);
}

export function normalizeServerUrl(url: string): string {
  if (!url) return '';
  try {
    const parsed = new URL(url);
    const protocol = parsed.protocol.toLowerCase();
    const host = parsed.host.toLowerCase();
    const pathname = parsed.pathname === '/' ? '' : stripTrailingSlashes(parsed.pathname);
    return `${protocol}//${host}${pathname}`;
  } catch {
    return stripTrailingSlashes(url.trim());
  }
}

export function serverAccountKey(url: string): string {
  return `server:${normalizeServerUrl(url)}`;
}

export function isServerAccountKey(key: string): boolean {
  return typeof key === 'string' && key.startsWith('server:');
}

export function serverUrlFromAccountKey(key: string): string {
  if (isServerAccountKey(key)) {
    return key.slice('server:'.length);
  }
  return key;
}
