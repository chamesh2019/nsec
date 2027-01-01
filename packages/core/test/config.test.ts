import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, it } from 'node:test';
import { loadConfig, resolveEnvOverrides } from '../src/config/index.js';

describe('Config Loader & Env Resolution', () => {
  let tempDir: string;

  beforeEach(async () => {
    tempDir = await fs.mkdtemp(path.join(os.tmpdir(), 'nullsec-config-test-'));
  });

  afterEach(async () => {
    await fs.rm(tempDir, { recursive: true, force: true });
    delete process.env.NSEC_PROJECT;
    delete process.env.NSEC_ENV;
    delete process.env.NSEC_SERVER_URL;
    delete process.env.NULLSEC_PROJECT;
    delete process.env.NULLSEC_ENV;
    delete process.env.NULLSEC_SERVER_URL;
  });

  it('loads config from nullsec.config.json', async () => {
    const configPath = path.join(tempDir, 'nullsec.config.json');
    await fs.writeFile(
      configPath,
      JSON.stringify({
        project: 'test-service',
        defaultEnvironment: 'staging',
        serverUrl: 'https://vault.example.org'
      })
    );

    const config = await loadConfig(tempDir);
    assert.equal(config.project, 'test-service');
    assert.equal(config.defaultEnvironment, 'staging');
    assert.equal(config.serverUrl, 'https://vault.example.org');
  });

  it('overrides config with NSEC_* environment variables', async () => {
    process.env.NSEC_PROJECT = 'env-override-proj';
    process.env.NSEC_ENV = 'production';
    process.env.NSEC_SERVER_URL = 'https://prod-vault.example.org';

    const overrides = resolveEnvOverrides();
    assert.equal(overrides.project, 'env-override-proj');
    assert.equal(overrides.defaultEnvironment, 'production');
    assert.equal(overrides.serverUrl, 'https://prod-vault.example.org');

    const config = await loadConfig(tempDir, overrides);
    assert.equal(config.project, 'env-override-proj');
  });
});
