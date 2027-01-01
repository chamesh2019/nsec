import { NullSec } from '@nsec/sdk';

const vault = new NullSec({
  project: 'my-local-app',
  env: 'production',
  serverUrl: process.env.NSEC_SERVER_URL || 'http://localhost:4000'
});

await vault.injectEnv();
console.log('Loaded secrets keys into process.env without touching disk.');
