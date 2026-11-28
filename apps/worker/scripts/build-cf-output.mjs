import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '../../..');
const outV1 = path.join(rootDir, '.cloudflare/output/v1');
const workerDir = path.join(outV1, 'workers/default');
const bundleDir = path.join(workerDir, 'bundle');
const assetsDir = path.join(workerDir, 'assets');

const workerSrc = path.join(rootDir, 'apps/worker/dist/worker.js');
const webDist = path.join(rootDir, 'apps/web/dist');

if (!fs.existsSync(workerSrc)) {
  throw new Error(`Missing built worker bundle at ${workerSrc}. Run bun run build first.`);
}
if (!fs.existsSync(webDist)) {
  throw new Error(`Missing built web assets at ${webDist}. Run bun run build first.`);
}

fs.rmSync(outV1, { recursive: true, force: true });
fs.mkdirSync(bundleDir, { recursive: true });
fs.mkdirSync(assetsDir, { recursive: true });

fs.copyFileSync(workerSrc, path.join(bundleDir, 'worker.js'));
fs.cpSync(webDist, assetsDir, { recursive: true });

const rootConfig = {
  producer: { name: 'ip-lens', version: '1.0.0' },
  buildContext: { isPreview: false },
};

const workerConfig = {
  name: process.env.CF_WORKER_NAME || 'ip-lens',
  compatibilityDate: '2026-11-28',
  compatibilityFlags: ['nodejs_compat'],
  workersDev: true,
  assets: {
    htmlHandling: 'auto-trailing-slash',
    notFoundHandling: 'single-page-application',
    runWorkerFirst: ['/api/*', '/agent.sh'],
  },
  observability: {
    enabled: true,
    logs: { enabled: true, headSamplingRate: 1 },
    traces: { enabled: true, headSamplingRate: 0.05 },
  },
  env: {
    ASSETS: { type: 'assets' },
    DB: {
      type: 'd1',
      name: 'ip-lens-db',
      id: process.env.CF_D1_DATABASE_ID || 'ab7eae8b-074b-4278-8417-bf9e99c1ee8e',
    },
    CACHE_TTL_GEO_SEC: { type: 'text', value: '86400' },
    CACHE_TTL_RISK_SEC: { type: 'text', value: '21600' },
    CACHE_TTL_DNSBL_SEC: { type: 'text', value: '1800' },
    REPORT_MAX_ITEMS: { type: 'text', value: '2000' },
  },
  manifest: {
    type: 'complete',
    mainModule: 'worker.js',
    modules: {
      'worker.js': { type: 'esm' },
    },
  },
};

fs.writeFileSync(path.join(outV1, 'config.json'), JSON.stringify(rootConfig, null, 2) + '\n');
fs.writeFileSync(
  path.join(workerDir, 'worker.config.json'),
  JSON.stringify(workerConfig, null, 2) + '\n'
);

console.log(`Generated Cloudflare Build Output v1 at ${outV1}`);
