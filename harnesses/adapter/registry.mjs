import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
const HARNESSES_ROOT = resolve(THIS_DIR, '..');

function validateManifest(name, manifest, harnessDir) {
  if (!manifest || typeof manifest !== 'object') {
    throw new Error(`Invalid adapter manifest for ${name}`);
  }
  if (manifest.harness !== name) {
    throw new Error(`Manifest harness mismatch: expected ${name}, got ${manifest.harness}`);
  }
  if (manifest.runs_outside_sandbox !== true) {
    throw new Error(`Harness ${name} must declare runs_outside_sandbox: true`);
  }
  if (manifest.local_execution_disabled !== true) {
    throw new Error(`Harness ${name} must declare local_execution_disabled: true`);
  }
  if (manifest.sandbox_optional !== true) {
    throw new Error(`Harness ${name} must declare sandbox_optional: true`);
  }
  if (!Array.isArray(manifest.supported_interfaces) || manifest.supported_interfaces.length === 0) {
    throw new Error(`Harness ${name} must declare non-empty supported_interfaces`);
  }
  for (const relField of ['dockerfile', 'launcher']) {
    const rel = manifest[relField];
    if (typeof rel !== 'string' || rel.trim().length === 0) {
      throw new Error(`Harness ${name} missing ${relField}`);
    }
    const full = join(harnessDir, rel);
    if (!existsSync(full)) {
      throw new Error(`Harness ${name} ${relField} does not exist: ${full}`);
    }
  }
  if (manifest.host_auth_only !== undefined && typeof manifest.host_auth_only !== 'boolean') {
    throw new Error(`Harness ${name} host_auth_only must be boolean when provided`);
  }
  return Object.freeze({ ...manifest, host_auth_only: Boolean(manifest.host_auth_only), directory: harnessDir });
}

export function loadHarnessRegistry(harnessesRoot = HARNESSES_ROOT) {
  const entries = readdirSync(harnessesRoot, { withFileTypes: true });
  const manifests = [];
  for (const entry of entries) {
    if (!entry.isDirectory()) continue;
    const harnessDir = join(harnessesRoot, entry.name);
    const manifestPath = join(harnessDir, 'adapter.json');
    if (!existsSync(manifestPath)) continue;
    const parsed = JSON.parse(readFileSync(manifestPath, 'utf8'));
    manifests.push(validateManifest(entry.name, parsed, harnessDir));
  }
  if (manifests.length === 0) {
    throw new Error(`No adapter.json manifests found under ${harnessesRoot}`);
  }
  manifests.sort((a, b) => {
    const orderA = typeof a.order === 'number' ? a.order : Number.MAX_SAFE_INTEGER;
    const orderB = typeof b.order === 'number' ? b.order : Number.MAX_SAFE_INTEGER;
    if (orderA !== orderB) return orderA - orderB;
    return a.harness.localeCompare(b.harness);
  });
  const registry = {};
  for (const manifest of manifests) {
    registry[manifest.harness] = manifest;
  }
  return Object.freeze(registry);
}

export const SUPPORTED_HARNESSES = Object.freeze(Object.keys(loadHarnessRegistry()));

export function getHarnessAdapter(harness, harnessesRoot = HARNESSES_ROOT) {
  const registry = loadHarnessRegistry(harnessesRoot);
  return registry[harness] ?? null;
}

export function isSupportedHarness(harness, harnessesRoot = HARNESSES_ROOT) {
  return getHarnessAdapter(harness, harnessesRoot) !== null;
}
