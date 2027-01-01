import { spawn } from 'node:child_process';
import { loadConfig } from '@nsec/core';
import { signDashboardTicketJwt } from '@nsec/crypto';
import { createCredentialStore, type KeyringStorage, type StorageMode } from '@nsec/keyring';
import { DEFAULT_SERVER_URL, getRequiredCredentials } from './auth-helper.js';
import { normalizeServerUrl } from './url-helpers.js';

export interface DashboardCommandOptions {
  serverUrl?: string;
  storage?: StorageMode;
  credentialStore?: KeyringStorage;
  noOpen?: boolean;
  cwd?: string;
}

export interface DashboardResult {
  dashboardUrl: string;
  email: string;
  serverUrl: string;
}

export async function executeDashboard(options: DashboardCommandOptions = {}): Promise<DashboardResult> {
  const cwd = options.cwd || process.cwd();
  let serverUrl = options.serverUrl;
  let storageMode = options.storage || 'keyring';

  try {
    const config = await loadConfig(cwd);
    serverUrl = serverUrl || config.serverUrl;
    storageMode = options.storage || config.storage || 'keyring';
  } catch {
    serverUrl = serverUrl || DEFAULT_SERVER_URL;
  }

  const normServerUrl = normalizeServerUrl(serverUrl);
  const store = options.credentialStore || (await createCredentialStore({ mode: storageMode }));
  const creds = await getRequiredCredentials('global', store, normServerUrl);

  const ticket = await signDashboardTicketJwt(
    { email: creds.email, serverUrl: normServerUrl },
    creds.signingPrivateKeyJwk,
    creds.signingPublicKeyJwk
  );

  const dashboardUrl = `${normServerUrl}/dashboard#auth=${encodeURIComponent(ticket)}`;

  if (!options.noOpen && process.env.NODE_ENV !== 'test') {
    try {
      openBrowser(dashboardUrl);
    } catch {
      // Ignore in headless/SSH environments
    }
  }

  return { dashboardUrl, email: creds.email, serverUrl: normServerUrl };
}

function openBrowser(url: string): void {
  const platform = process.platform;
  if (platform === 'darwin') {
    spawn('open', [url], { detached: true, stdio: 'ignore' }).unref();
  } else if (platform === 'win32') {
    spawn('cmd.exe', ['/c', 'start', '""', url], { detached: true, stdio: 'ignore' }).unref();
  } else {
    spawn('xdg-open', [url], { detached: true, stdio: 'ignore' }).unref();
  }
}
