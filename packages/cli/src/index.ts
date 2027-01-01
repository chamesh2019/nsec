import { Command } from 'commander';
import {
  executeAddMember,
  executeCreateToken,
  executeDashboard,
  executeDemoteUser,
  executeGet,
  executeInit,
  executeInvite,
  executeK8sCreateRole,
  executeK8sGrantRole,
  executeK8sListClusters,
  executeK8sListRoles,
  executeK8sRegisterCluster,
  executeK8sRevokeRole,
  executeListInvites,
  executeListKeys,
  executeListUsers,
  executeMigrate,
  executePromoteUser,
  executeRegister,
  executeRevokeInvite,
  executeRotateKeys,
  executeRun,
  executeSet,
  executeWhoami
} from './commands/index.js';

export * from './cache.js';
export * from './commands/index.js';
export * from './runner.js';

export const CLI_VERSION = '0.4.0';

export function buildCliProgram(): Command {
  const program = new Command();

  program
    .name('nsec')
    .description('NullSec - Zero-knowledge secret vault for local runtime process injection, CI/CD, and Kubernetes')
    .version(CLI_VERSION);

  program
    .command('run')
    .description('Fetch and decrypt secrets in memory, then spawn target process with injected process.env')
    .option('-e, --env <environment>', 'Target project environment (e.g. development, staging, production)')
    .option('--storage <mode>', 'Credential store mode: keyring, file, memory')
    .option('--no-keyring', 'Bypass OS Keyring and use file storage')
    .option('--offline', 'Run offline using locally cached encrypted secrets')
    .option('--no-cache', 'Bypass reading and writing to secrets cache')
    .argument('<command...>', 'Command and arguments to execute')
    .allowUnknownOption()
    .action(async (commandArgs, options) => {
      try {
        const storageMode = options.keyring === false ? 'file' : options.storage;
        const exitCode = await executeRun({
          env: options.env,
          configOverride: storageMode ? { storage: storageMode } : undefined,
          offline: Boolean(options.offline),
          noCache: options.cache === false,
          command: commandArgs
        });
        process.exit(exitCode);
      } catch (err: unknown) {
        console.error(`Error: ${(err as Error)?.message}`);
        process.exit(1);
      }
    });

  program
    .command('register <email>')
    .alias('login')
    .description('Generate local Ed25519/X25519 JWKs in OS Keyring and register public keys with the server')
    .option('-s, --server <url>', 'NullSec Server URL')
    .option('-t, --token <token>', 'Invite token or server bootstrap token')
    .option('--storage <mode>', 'Credential storage mode (keyring | file)')
    .action(async (email, options) => {
      try {
        const res = await executeRegister(email, {
          serverUrl: options.server,
          token: options.token,
          storage: options.storage
        });
        const roleStr = res.role ? ` (${res.role})` : '';
        console.log(`Registered identity "${res.email}"${roleStr} with ${res.serverUrl}`);
      } catch (err: unknown) {
        console.error(`Error: ${(err as Error)?.message}`);
        process.exit(1);
      }
    });

  program
    .command('invite <email>')
    .description('Generate a single-use invite token for a new user (admin only)')
    .option('-r, --role <role>', 'Server role for the invitee (admin | member)', 'member')
    .option('-s, --server <url>', 'NullSec Server URL')
    .option('--days <days>', 'Invite expiration in days')
    .option('--storage <mode>', 'Credential storage mode')
    .action(async (email, options) => {
      try {
        const days = options.days ? parseInt(options.days, 10) : undefined;
        const res = await executeInvite(email, {
          role: options.role,
          serverUrl: options.server,
          expiresInDays: days,
          storage: options.storage
        });
        console.log(`Created invite for "${res.email}" (${res.role})`);
        console.log(`  ${res.registrationCommand}`);
      } catch (err: unknown) {
        console.error(`Error: ${(err as Error)?.message}`);
        process.exit(1);
      }
    });

  program
    .command('rotate-keys')
    .description('Generate a new Ed25519/X25519 JWK bundle and update public keys on the server')
    .option('-s, --server <url>', 'NullSec Server URL')
    .option('--storage <mode>', 'Credential storage mode')
    .action(async (options) => {
      try {
        const res = await executeRotateKeys({ serverUrl: options.server, storage: options.storage });
        console.log(`Cryptographic keys rotated for "${res.email}" on ${res.serverUrl}`);
      } catch (err: unknown) {
        console.error(`Error: ${(err as Error)?.message}`);
        process.exit(1);
      }
    });

  program
    .command('dashboard')
    .description('Open the web administration dashboard with zero-knowledge JWS ticket login')
    .option('-s, --server <url>', 'NullSec Server URL')
    .option('--storage <mode>', 'Credential store mode')
    .option('--no-open', 'Do not automatically launch system browser')
    .action(async (options) => {
      try {
        const res = await executeDashboard({
          serverUrl: options.server,
          storage: options.storage,
          noOpen: options.open === false
        });
        if (options.open === false) {
          console.log(`Authenticated dashboard URL for "${res.email}":`);
          console.log(`  ${res.dashboardUrl}`);
        } else {
          console.log(`Opened NullSec dashboard at ${res.serverUrl}/dashboard`);
        }
      } catch (err: unknown) {
        console.error(`Error: ${(err as Error)?.message}`);
        process.exit(1);
      }
    });

  const adminCmd = program.command('admin').description('Server administration (admin only)');
  adminCmd
    .command('users')
    .option('-s, --server <url>', 'Server URL')
    .option('--storage <mode>', 'Credential store mode')
    .action(async (options) => {
      try {
        const users = await executeListUsers({ serverUrl: options.server, storage: options.storage });
        for (const u of users) console.log(`  • ${u.email} [${u.role}] (${u.createdAt.slice(0, 10)})`);
      } catch (err: unknown) {
        console.error(`Error: ${(err as Error)?.message}`);
        process.exit(1);
      }
    });
  adminCmd
    .command('promote <email>')
    .option('-s, --server <url>', 'Server URL')
    .option('--storage <mode>', 'Credential store mode')
    .action(async (email, options) => {
      try {
        const user = await executePromoteUser(email, { serverUrl: options.server, storage: options.storage });
        console.log(`Promoted "${user.email}" to admin`);
      } catch (err: unknown) {
        console.error(`Error: ${(err as Error)?.message}`);
        process.exit(1);
      }
    });
  adminCmd
    .command('demote <email>')
    .option('-s, --server <url>', 'Server URL')
    .option('--storage <mode>', 'Credential store mode')
    .action(async (email, options) => {
      try {
        const user = await executeDemoteUser(email, { serverUrl: options.server, storage: options.storage });
        console.log(`Demoted "${user.email}" to member`);
      } catch (err: unknown) {
        console.error(`Error: ${(err as Error)?.message}`);
        process.exit(1);
      }
    });
  adminCmd
    .command('invites')
    .option('-s, --server <url>', 'Server URL')
    .option('--storage <mode>', 'Credential store mode')
    .action(async (options) => {
      try {
        const invites = await executeListInvites({ serverUrl: options.server, storage: options.storage });
        for (const inv of invites) console.log(`  • ${inv.email} (${inv.role}) - ID: ${inv.id}`);
      } catch (err: unknown) {
        console.error(`Error: ${(err as Error)?.message}`);
        process.exit(1);
      }
    });
  adminCmd
    .command('revoke-invite <id>')
    .option('-s, --server <url>', 'Server URL')
    .option('--storage <mode>', 'Credential store mode')
    .action(async (id, options) => {
      try {
        await executeRevokeInvite(id, { serverUrl: options.server, storage: options.storage });
        console.log(`Revoked invite "${id}"`);
      } catch (err: unknown) {
        console.error(`Error: ${(err as Error)?.message}`);
        process.exit(1);
      }
    });

  // Kubernetes auth management commands (pure REST, zero @kubernetes/client-node dependency)
  const k8sCmd = program.command('k8s').description('Manage zero-knowledge Kubernetes auth clusters and roles');
  const k8sClusterCmd = k8sCmd.command('cluster').description('Manage Kubernetes cluster auth configs');
  k8sClusterCmd
    .command('register <name>')
    .requiredOption('--mode <mode>', 'Auth verification mode: oidc | token_review')
    .option('--issuer <url>', 'OIDC issuer URL')
    .option('--jwks-uri <url>', 'OIDC JWKS URI')
    .option('--k8s-api <url>', 'Kubernetes API server URL (for token_review mode)')
    .option('--ca-cert-file <path>', 'Path to cluster CA certificate PEM')
    .option('--reviewer-jwt <jwt>', 'TokenReview bearer JWT')
    .option('-s, --server <url>', 'Server URL')
    .option('--storage <mode>', 'Credential store mode')
    .action(async (name, options) => {
      try {
        const cluster = await executeK8sRegisterCluster(name, {
          mode: options.mode,
          issuer: options.issuer,
          jwksUri: options.jwksUri,
          kubernetesApiUrl: options.k8sApi,
          caCertFile: options.caCertFile,
          reviewerJwt: options.reviewerJwt,
          serverUrl: options.server,
          storage: options.storage
        });
        console.log(`Registered Kubernetes cluster "${cluster.name}" (${cluster.id}) [${cluster.mode}]`);
      } catch (err: unknown) {
        console.error(`Error: ${(err as Error)?.message}`);
        process.exit(1);
      }
    });
  k8sClusterCmd
    .command('list')
    .option('-s, --server <url>', 'Server URL')
    .option('--storage <mode>', 'Credential store mode')
    .action(async (options) => {
      try {
        const clusters = await executeK8sListClusters({ serverUrl: options.server, storage: options.storage });
        for (const cl of clusters) console.log(`  • ${cl.name} (${cl.id}) [${cl.mode}]`);
      } catch (err: unknown) {
        console.error(`Error: ${(err as Error)?.message}`);
        process.exit(1);
      }
    });

  const k8sRoleCmd = k8sCmd.command('role').description('Manage Kubernetes workload roles');
  k8sRoleCmd
    .command('create <roleName>')
    .requiredOption('--cluster <cluster>', 'Registered cluster ID or name')
    .requiredOption('-e, --env <env>', 'Project environment')
    .requiredOption('--namespaces <list>', 'Comma-separated allowed namespaces (or *)')
    .requiredOption('--service-accounts <list>', 'Comma-separated allowed ServiceAccount names (or *)')
    .option('--public-key-file <path>', 'Path to cluster/role X25519 public JWK file')
    .option('--generate-key-out <path>', 'Generate X25519 keypair and write private JWK to path')
    .option('--audience <aud>', 'Expected projected SA JWT audience', 'nullsec')
    .option('-s, --server <url>', 'Server URL')
    .option('--storage <mode>', 'Credential store mode')
    .action(async (roleName, options) => {
      try {
        const role = await executeK8sCreateRole(roleName, {
          cluster: options.cluster,
          env: options.env,
          namespaces: String(options.namespaces)
            .split(',')
            .map((s) => s.trim()),
          serviceAccounts: String(options.serviceAccounts)
            .split(',')
            .map((s) => s.trim()),
          publicKeyFile: options.publicKeyFile,
          generateKeyOut: options.generateKeyOut,
          audience: options.audience,
          serverUrl: options.server,
          storage: options.storage
        });
        console.log(`Created Kubernetes role "${role.name}" (${role.id}) for environment "${role.environment}"`);
      } catch (err: unknown) {
        console.error(`Error: ${(err as Error)?.message}`);
        process.exit(1);
      }
    });
  k8sRoleCmd
    .command('list')
    .option('-s, --server <url>', 'Server URL')
    .option('--storage <mode>', 'Credential store mode')
    .action(async (options) => {
      try {
        const roles = await executeK8sListRoles({ serverUrl: options.server, storage: options.storage });
        for (const r of roles) {
          console.log(`  • ${r.name} (${r.id}) env=${r.environment} keyGranted=${Boolean(r.hasWrappedKey)}`);
        }
      } catch (err: unknown) {
        console.error(`Error: ${(err as Error)?.message}`);
        process.exit(1);
      }
    });
  k8sCmd
    .command('grant <roleName>')
    .description('Wrap and upload the project master key for a Kubernetes role')
    .option('-s, --server <url>', 'Server URL')
    .option('--storage <mode>', 'Credential store mode')
    .action(async (roleName, options) => {
      try {
        const res = await executeK8sGrantRole(roleName, { serverUrl: options.server, storage: options.storage });
        console.log(`Granted Kubernetes role "${res.role}" access to environment "${res.environment}"`);
      } catch (err: unknown) {
        console.error(`Error: ${(err as Error)?.message}`);
        process.exit(1);
      }
    });
  k8sCmd
    .command('revoke <roleName>')
    .description('Revoke and delete a Kubernetes role and its wrapped key')
    .option('-s, --server <url>', 'Server URL')
    .option('--storage <mode>', 'Credential store mode')
    .action(async (roleName, options) => {
      try {
        const res = await executeK8sRevokeRole(roleName, { serverUrl: options.server, storage: options.storage });
        console.log(`Revoked Kubernetes role "${res.role}"`);
      } catch (err: unknown) {
        console.error(`Error: ${(err as Error)?.message}`);
        process.exit(1);
      }
    });

  program
    .command('whoami')
    .description('Display current local identity, server connection, and key fingerprints')
    .option('-s, --server <url>', 'Server URL to check')
    .option('--storage <mode>', 'Credential store mode')
    .action(async (options) => {
      try {
        const res = await executeWhoami({ serverUrl: options.server, storage: options.storage });
        for (const id of res.identities) {
          console.log(`  • ${id.serverUrl} — ${id.userEmail} (${id.storage})`);
          if (id.signingKeyFingerprint) console.log(`    Signing Key:    ${id.signingKeyFingerprint} (Ed25519)`);
          if (id.encryptionKeyFingerprint) console.log(`    Encryption Key: ${id.encryptionKeyFingerprint} (X25519)`);
        }
      } catch (err: unknown) {
        console.error(`Error: ${(err as Error)?.message}`);
        process.exit(1);
      }
    });

  program
    .command('keys')
    .description('List all server identities stored on this machine')
    .option('--storage <mode>', 'Credential store mode')
    .action(async (options) => {
      try {
        const keys = await executeListKeys({ storage: options.storage });
        for (const k of keys) console.log(`  • ${k}`);
      } catch (err: unknown) {
        console.error(`Error: ${(err as Error)?.message}`);
        process.exit(1);
      }
    });

  program
    .command('init')
    .description('Initialize a new NullSec project and write nullsec.config.json')
    .option('-p, --project <name>', 'Project identifier')
    .option('-s, --server <url>', 'Server URL')
    .option('-e, --email <email>', 'User identity email')
    .option('--storage <mode>', 'Credential storage mode (keyring | file)')
    .action(async (options) => {
      try {
        const res = await executeInit({
          project: options.project,
          serverUrl: options.server,
          email: options.email,
          storage: options.storage
        });
        console.log(`Initialized NullSec project "${res.project}"`);
      } catch (err: unknown) {
        console.error(`Error: ${(err as Error)?.message}`);
        process.exit(1);
      }
    });

  program
    .command('set <key> <value>')
    .description('Encrypt and save a secret value for the active environment')
    .option('-e, --env <environment>', 'Target environment')
    .action(async (key, value, options) => {
      try {
        const res = await executeSet(key, value, { env: options.env });
        console.log(`Secret "${res.key}" updated (version ${res.version})`);
      } catch (err: unknown) {
        console.error(`Error: ${(err as Error)?.message}`);
        process.exit(1);
      }
    });

  program
    .command('get [key]')
    .description('Decrypt and view secret values in client memory')
    .option('-e, --env <environment>', 'Target environment')
    .action(async (key, options) => {
      try {
        const res = await executeGet(key, { env: options.env });
        if (typeof res === 'string') console.log(res);
        else console.table(res);
      } catch (err: unknown) {
        console.error(`Error: ${(err as Error)?.message}`);
        process.exit(1);
      }
    });

  program
    .command('migrate <file>')
    .description('Migrate secrets from a .env file into NullSec and redact values in place')
    .option('-e, --env <environment>', 'Target environment')
    .option('--storage <mode>', 'Credential store mode (keyring | file)')
    .option('--dry-run', 'Preview parsed entries without modifying files')
    .action(async (file, options) => {
      try {
        const res = await executeMigrate({
          file,
          env: options.env,
          dryRun: options.dryRun,
          configOverride: options.storage ? { storage: options.storage } : undefined
        });
        console.log(
          res.dryRun
            ? `Dry run: parsed ${res.uploaded.length} entries from ${res.file}`
            : `Migrated ${res.uploaded.length} secret(s) and redacted ${res.redactedCount} value(s) in ${res.file}`
        );
      } catch (err: unknown) {
        console.error(`Error: ${(err as Error)?.message}`);
        process.exit(1);
      }
    });

  const memberCmd = program.command('member').description('Manage project members and zero-knowledge key sharing');
  memberCmd
    .command('add <email>')
    .option('-r, --role <role>', 'Member role (admin | developer | viewer)', 'developer')
    .option('-e, --environments <envs>', 'Comma-separated environments to share')
    .action(async (email, options) => {
      try {
        const envs = options.environments ? String(options.environments).split(',') : undefined;
        await executeAddMember(email, { role: options.role, environments: envs });
        console.log(`Member "${email}" added to project`);
      } catch (err: unknown) {
        console.error(`Error: ${(err as Error)?.message}`);
        process.exit(1);
      }
    });

  const tokenCmd = program.command('token').description('Manage zero-knowledge split-key CI/CD service tokens');
  tokenCmd
    .command('create')
    .option('-e, --env <environment>', 'Target environment', 'production')
    .option('-n, --name <name>', 'Token description name')
    .option('--expires-at <iso>', 'Optional ISO expiration timestamp')
    .action(async (options) => {
      try {
        const res = await executeCreateToken({ env: options.env, name: options.name, expiresAt: options.expiresAt });
        console.log(`Split-key service token generated (save now; shown once):\n${res.token}`);
      } catch (err: unknown) {
        console.error(`Error: ${(err as Error)?.message}`);
        process.exit(1);
      }
    });

  return program;
}

const isCliEntry =
  process.argv[1] &&
  !process.argv[1].includes('test') &&
  (process.argv[1].endsWith('nsec') ||
    process.argv[1].endsWith('nullsec') ||
    process.argv[1].endsWith('index.js') ||
    process.argv[1].endsWith('index.ts'));

if (isCliEntry) {
  const program = buildCliProgram();
  program.parseAsync(process.argv);
}
