import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, it } from 'node:test';
import {
  encryptSecretsPayload,
  generateEncryptionKeyPair,
  generateProjectMasterKey,
  type JWK,
  wrapProjectKeyForRecipient
} from '@nsec/crypto';
import { NullSecAgent } from '../src/agent.js';
import { renderTemplateString, SecretRenderer } from '../src/renderer.js';

describe('@nsec/agent', () => {
  let tmpDir: string;
  let tokenFile: string;

  beforeEach(async () => {
    tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'nullsec-agent-test-'));
    tokenFile = path.join(tmpDir, 'sa-token');
    await fs.writeFile(tokenFile, 'mock.sa.jwt', 'utf-8');
  });

  afterEach(async () => {
    await fs.rm(tmpDir, { recursive: true, force: true });
  });

  it('renders files, dotenv, json, and template atomically with 0o600 permissions', async () => {
    const renderer = new SecretRenderer();
    const secrets = { DB_URL: 'postgres://localhost/db', GREETING: 'hello "world"\nline2' };

    const filesDir = path.join(tmpDir, 'files');
    await renderer.render(secrets, { outputDir: filesDir, format: 'files' });
    assert.equal(await fs.readFile(path.join(filesDir, 'DB_URL'), 'utf-8'), 'postgres://localhost/db');
    if (process.platform !== 'win32') {
      const st = await fs.stat(path.join(filesDir, 'DB_URL'));
      assert.equal(st.mode & 0o777, 0o600);
    }

    // Stale key cleanup
    await renderer.render({ DB_URL: 'postgres://new' }, { outputDir: filesDir, format: 'files' });
    await assert.rejects(() => fs.stat(path.join(filesDir, 'GREETING')));

    const dotenvDir = path.join(tmpDir, 'dotenv');
    await renderer.render(secrets, { outputDir: dotenvDir, format: 'dotenv' });
    const dotenvContent = await fs.readFile(path.join(dotenvDir, '.env'), 'utf-8');
    assert.ok(dotenvContent.includes('DB_URL="postgres://localhost/db"'));
    assert.ok(dotenvContent.includes('GREETING="hello \\"world\\"\\nline2"'));

    const jsonDir = path.join(tmpDir, 'json');
    await renderer.render(secrets, { outputDir: jsonDir, format: 'json' });
    assert.deepEqual(JSON.parse(await fs.readFile(path.join(jsonDir, 'secrets.json'), 'utf-8')), secrets);

    assert.equal(renderTemplateString('url={{ .Secrets.DB_URL }}', secrets), 'url=postgres://localhost/db');
    const tplDir = path.join(tmpDir, 'tpl');
    await renderer.render(secrets, {
      outputDir: tplDir,
      format: 'template',
      templateContent: 'dsn: {{ .Secrets.DB_URL }}',
      templateOutput: 'app.yaml'
    });
    assert.equal(await fs.readFile(path.join(tplDir, 'app.yaml'), 'utf-8'), 'dsn: postgres://localhost/db');
  });

  it('uses ephemeral in-memory X25519 keypair in broker mode and skips rewriting unchanged versions', async () => {
    const brokerKey = await generateEncryptionKeyPair();
    const pk = await generateProjectMasterKey();
    let version = 1;
    let currentValue = 'v1-secret';

    const mockFetch: typeof fetch = async (input, init) => {
      assert.equal(String(input), 'https://broker.nullsec-system.svc/v1/k8s/rewrap');
      const body = JSON.parse(String(init?.body || '{}')) as { ephemeralPublicJwk: JWK; serviceAccountJwt: string };
      assert.equal(body.serviceAccountJwt, 'mock.sa.jwt');
      assert.equal(body.ephemeralPublicJwk.d, undefined);

      // Broker unwraps PK and re-wraps to pod's ephemeral key without decrypting secretsPayload
      const wrappedForBroker = await wrapProjectKeyForRecipient(pk, brokerKey.publicKeyJwk);
      void wrappedForBroker;
      const ephemeralWrappedProjectKey = await wrapProjectKeyForRecipient(pk, body.ephemeralPublicJwk);
      const secretsPayload = await encryptSecretsPayload({ API_KEY: currentValue }, pk, version);

      return new Response(
        JSON.stringify({
          secretsPayload,
          ephemeralWrappedProjectKey,
          version,
          updatedAt: new Date().toISOString()
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    };

    const outDir = path.join(tmpDir, 'out');
    const agent = new NullSecAgent({
      mode: 'init',
      project: 'payments',
      environment: 'production',
      role: 'payments-api',
      brokerUrl: 'https://broker.nullsec-system.svc',
      saTokenPath: tokenFile,
      outputDir: outDir,
      format: 'files',
      fetchImpl: mockFetch
    });

    const first = await agent.runOnce();
    assert.equal(first.updated, true);
    assert.equal(first.version, 1);
    assert.equal(await fs.readFile(path.join(outDir, 'API_KEY'), 'utf-8'), 'v1-secret');

    const second = await agent.runOnce();
    assert.equal(second.updated, false);

    version = 2;
    currentValue = 'v2-rotated';
    const third = await agent.runOnce();
    assert.equal(third.updated, true);
    assert.equal(third.version, 2);
    assert.equal(await fs.readFile(path.join(outDir, 'API_KEY'), 'utf-8'), 'v2-rotated');
  });
});
