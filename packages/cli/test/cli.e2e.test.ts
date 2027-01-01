import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import type { Server } from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { decryptSecretsPayload, generateEncryptionKeyPair, unwrapProjectKeyWithPrivateKey } from '@nsec/crypto';
import { MemoryStorageProvider } from '@nsec/keyring';
import { createHonoServer, MemoryDatabaseAdapter, serveServer } from '@nsec/server';
import {
  buildCliProgram,
  executeAddMember,
  executeCreateToken,
  executeDashboard,
  executeGet,
  executeInit,
  executeInvite,
  executeK8sCreateRole,
  executeK8sGrantRole,
  executeK8sListClusters,
  executeK8sListRoles,
  executeK8sRegisterCluster,
  executeListUsers,
  executeMigrate,
  executeRegister,
  executeRotateKeys,
  executeRun,
  executeSet,
  executeWhoami,
  normalizeServerUrl,
  SecretsCache
} from '../src/index.js';

describe('@nsec/cli end-to-end (developer PC + split tokens + K8s admin)', () => {
  let server: Server;
  let serverUrl: string;
  let workDir: string;
  let cacheDir: string;
  let adminStore: MemoryStorageProvider;
  let bobStore: MemoryStorageProvider;
  let db: MemoryDatabaseAdapter;

  before(async () => {
    db = new MemoryDatabaseAdapter();
    const app = createHonoServer({ db });
    const started = await serveServer(app);
    server = started.server;
    serverUrl = started.url;

    workDir = await fs.mkdtemp(path.join(os.tmpdir(), 'nullsec-cli-e2e-'));
    cacheDir = await fs.mkdtemp(path.join(os.tmpdir(), 'nullsec-cli-cache-'));
    adminStore = new MemoryStorageProvider();
    bobStore = new MemoryStorageProvider();
  });

  after(async () => {
    server.close();
    await fs.rm(workDir, { recursive: true, force: true });
    await fs.rm(cacheDir, { recursive: true, force: true });
  });

  it('normalizes server URLs in linear time without backtracking', () => {
    assert.equal(normalizeServerUrl('http://localhost:4000///'), 'http://localhost:4000');
    assert.equal(normalizeServerUrl('https://Vault.Example.COM/api///'), 'https://vault.example.com/api');
    const longSlashInput = `http://localhost:4000/${'/'.repeat(50_000)}a`;
    assert.equal(normalizeServerUrl(longSlashInput), longSlashInput);
  });

  it('registers commands including k8s, without legacy zvault alias', () => {
    const program = buildCliProgram();
    const names = program.commands.map((c) => c.name());
    for (const expected of [
      'run',
      'register',
      'init',
      'set',
      'get',
      'migrate',
      'member',
      'token',
      'k8s',
      'dashboard'
    ]) {
      assert.ok(names.includes(expected), `Missing command: ${expected}`);
    }
  });

  it('runs full developer PC workflow, offline cache, split-key token, .env migrate, and K8s role grant', async () => {
    // 1. Register admin & init project
    const reg = await executeRegister('alice@example.com', { serverUrl, credentialStore: adminStore });
    assert.equal(reg.role, 'admin');

    const init = await executeInit({
      project: 'demo-app',
      serverUrl,
      email: 'alice@example.com',
      credentialStore: adminStore,
      cwd: workDir
    });
    assert.equal(init.project, 'demo-app');

    // 2. Whoami displays Ed25519 + X25519 fingerprints
    const who = await executeWhoami({ cwd: workDir, credentialStore: adminStore });
    assert.equal(who.userEmail, 'alice@example.com');
    assert.ok(who.signingKeyFingerprint);
    assert.ok(who.encryptionKeyFingerprint);

    // 3. Set & get secret
    const origCwd = process.cwd();
    process.chdir(workDir);
    try {
      const setRes = await executeSet('API_KEY', 'secret_dev_123', { env: 'development', credentialStore: adminStore });
      assert.equal(setRes.version, 1);
      const val = await executeGet('API_KEY', { env: 'development', credentialStore: adminStore });
      assert.equal(val, 'secret_dev_123');

      // 4. Migrate .env file & verify in-place redaction
      const envFile = path.join(workDir, '.env.local');
      await fs.writeFile(envFile, 'DB_HOST=localhost\nDB_PASS="super_secret"\n', 'utf-8');
      const mig = await executeMigrate({
        file: envFile,
        env: 'development',
        credentialStore: adminStore,
        cwd: workDir
      });
      assert.equal(mig.uploaded.length, 2);
      const redacted = await fs.readFile(envFile, 'utf-8');
      assert.ok(redacted.includes('DB_PASS="[REDACTED]"'));
      assert.ok(!redacted.includes('super_secret'));

      // 5. Runtime process injection (`nsec run`) + populates offline cache
      const outFile = path.join(workDir, 'injected.txt');
      const cache = new SecretsCache(cacheDir);
      const exitCode = await executeRun({
        env: 'development',
        credentialStore: adminStore,
        cacheStore: cache,
        command: [
          process.execPath,
          '-e',
          `require('fs').writeFileSync(${JSON.stringify(outFile)}, process.env.API_KEY + ':' + process.env.DB_PASS)`
        ]
      });
      assert.equal(exitCode, 0);
      assert.equal(await fs.readFile(outFile, 'utf-8'), 'secret_dev_123:super_secret');

      // 6. Offline mode using cached JWE envelope
      const offlineOut = path.join(workDir, 'offline.txt');
      const offlineExit = await executeRun({
        env: 'development',
        credentialStore: adminStore,
        cacheStore: cache,
        offline: true,
        command: [
          process.execPath,
          '-e',
          `require('fs').writeFileSync(${JSON.stringify(offlineOut)}, process.env.API_KEY)`
        ]
      });
      assert.equal(offlineExit, 0);
      assert.equal(await fs.readFile(offlineOut, 'utf-8'), 'secret_dev_123');

      // 7. Split-key CI/CD service token (`nsec token create` + `nsec run` with NSEC_TOKEN)
      const tok = await executeCreateToken({ env: 'development', name: 'ci-runner', credentialStore: adminStore });
      assert.ok(tok.token.startsWith('nst_tok_') && tok.token.includes('.'));

      const ciOut = path.join(workDir, 'ci.txt');
      const ciExit = await executeRun({
        env: 'development',
        serviceToken: tok.token,
        command: [process.execPath, '-e', `require('fs').writeFileSync(${JSON.stringify(ciOut)}, process.env.DB_PASS)`]
      });
      assert.equal(ciExit, 0);
      assert.equal(await fs.readFile(ciOut, 'utf-8'), 'super_secret');

      // 8. Invite + register Bob + member add
      const invite = await executeInvite('bob@example.com', { serverUrl, credentialStore: adminStore, cwd: workDir });
      await executeRegister('bob@example.com', { serverUrl, token: invite.token, credentialStore: bobStore });
      await executeAddMember('bob@example.com', {
        role: 'developer',
        environments: ['development'],
        credentialStore: adminStore,
        cwd: workDir
      });
      const bobVal = await executeGet('API_KEY', { env: 'development', credentialStore: bobStore });
      assert.equal(bobVal, 'secret_dev_123');

      // 9. Admin list users & dashboard ticket URL
      const users = await executeListUsers({ serverUrl, credentialStore: adminStore, cwd: workDir });
      assert.equal(users.length, 2);
      const dash = await executeDashboard({ serverUrl, credentialStore: adminStore, noOpen: true, cwd: workDir });
      assert.ok(dash.dashboardUrl.includes('/dashboard#auth='));

      // 10. Rotate keys
      await executeRotateKeys({ serverUrl, credentialStore: bobStore, cwd: workDir });

      // 11. Kubernetes cluster + role creation + grant (admin CLI talks REST only)
      const cluster = await executeK8sRegisterCluster('staging-cluster', {
        mode: 'token_review',
        kubernetesApiUrl: 'https://k8s.staging.internal',
        credentialStore: adminStore,
        cwd: workDir
      });
      assert.equal((await executeK8sListClusters({ credentialStore: adminStore, cwd: workDir })).length, 1);

      const roleKeyPair = await generateEncryptionKeyPair();
      const pubFile = path.join(workDir, 'role.pub.jwk.json');
      await fs.writeFile(pubFile, JSON.stringify(roleKeyPair.publicKeyJwk), 'utf-8');

      await executeK8sCreateRole('demo-api', {
        cluster: cluster.id,
        env: 'development',
        namespaces: ['demo'],
        serviceAccounts: ['api-sa'],
        publicKeyFile: pubFile,
        credentialStore: adminStore,
        cwd: workDir
      });

      await executeK8sGrantRole('demo-api', { credentialStore: adminStore, cwd: workDir });
      const roles = await executeK8sListRoles({ credentialStore: adminStore, cwd: workDir });
      assert.equal(roles[0].hasWrappedKey, true);

      // Verify server stored a wrapped key decryptable by role private key
      const storedSec = await db.getSecrets((await db.getProject('demo-app'))!.id, 'development');
      const unwrappedPk = await unwrapProjectKeyWithPrivateKey(
        storedSec!.projectKeys[roles[0].id],
        roleKeyPair.privateKeyJwk
      );
      const plain = await decryptSecretsPayload(storedSec!.secretsPayload, unwrappedPk);
      assert.equal(plain.API_KEY, 'secret_dev_123');
    } finally {
      process.chdir(origCwd);
    }
  });
});
