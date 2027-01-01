import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import * as core from '../src/index.js';

describe('@nsec/core exports', () => {
  it('exports schemas, config loaders, client, and errors', () => {
    assert.ok(core.NullSecConfigSchema);
    assert.ok(core.loadConfig);
    assert.ok(core.NullSecApiClient);
    assert.ok(core.NullSecError);
    assert.ok(core.RegisterK8sClusterInputSchema);
    assert.equal(core.CORE_VERSION, '0.4.0');
  });
});
