#!/usr/bin/env node
/**
 * Builds self-contained static GitHub Pages bundle into `web/dist/`
 * with deterministic content-hash cache-busting query strings on CSS/JS assets.
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const WEB_DIR = path.join(ROOT, 'web');
const DIST_DIR = path.join(WEB_DIR, 'dist');

const COPY_FILES = [
  ['styles.css', 'styles.css'],
  ['app.js', 'app.js'],
  [path.join('public', 'deployment.json'), 'deployment.json'],
];

const OPTIONAL_STATIC = [
  [path.join('public', 'keylease-demo.mp4'), 'keylease-demo.mp4'],
];

fs.rmSync(DIST_DIR, { recursive: true, force: true });
fs.mkdirSync(DIST_DIR, { recursive: true });

const hashes = {};
for (const [srcRel, dstRel] of COPY_FILES) {
  const src = path.join(WEB_DIR, srcRel);
  const dst = path.join(DIST_DIR, dstRel);
  if (!fs.existsSync(src)) {
    throw new Error(`Missing build input: ${src}`);
  }
  const buf = fs.readFileSync(src);
  hashes[dstRel] = crypto.createHash('sha256').update(buf).digest('hex').slice(0, 8);
  fs.mkdirSync(path.dirname(dst), { recursive: true });
  fs.writeFileSync(dst, buf);
}

let html = fs.readFileSync(path.join(WEB_DIR, 'index.html'), 'utf8');
html = html
  .replace('./styles.css', `./styles.css?v=${hashes['styles.css']}`)
  .replace('./app.js', `./app.js?v=${hashes['app.js']}`);
fs.writeFileSync(path.join(DIST_DIR, 'index.html'), html, 'utf8');

for (const [srcRel, dstRel] of OPTIONAL_STATIC) {
  const src = path.join(WEB_DIR, srcRel);
  if (fs.existsSync(src)) {
    fs.copyFileSync(src, path.join(DIST_DIR, dstRel));
  }
}

// Prevent GitHub Pages Jekyll from hiding dotfiles/folders
fs.writeFileSync(path.join(DIST_DIR, '.nojekyll'), '\n', 'utf8');

console.log(
  `Built static web console to ${DIST_DIR} (styles=${hashes['styles.css']}, app=${hashes['app.js']}, deployment=${hashes['deployment.json']})`,
);
