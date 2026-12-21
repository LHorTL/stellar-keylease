#!/usr/bin/env node
/**
 * Builds self-contained static GitHub Pages bundle into `web/dist/`.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const WEB_DIR = path.join(ROOT, 'web');
const DIST_DIR = path.join(WEB_DIR, 'dist');

const FILES = [
  ['index.html', 'index.html'],
  ['styles.css', 'styles.css'],
  ['app.js', 'app.js'],
  [path.join('public', 'deployment.json'), 'deployment.json'],
];

fs.rmSync(DIST_DIR, { recursive: true, force: true });
fs.mkdirSync(DIST_DIR, { recursive: true });

for (const [srcRel, dstRel] of FILES) {
  const src = path.join(WEB_DIR, srcRel);
  const dst = path.join(DIST_DIR, dstRel);
  if (!fs.existsSync(src)) {
    throw new Error(`Missing build input: ${src}`);
  }
  fs.mkdirSync(path.dirname(dst), { recursive: true });
  fs.copyFileSync(src, dst);
}

// Prevent GitHub Pages Jekyll from hiding dotfiles/folders
fs.writeFileSync(path.join(DIST_DIR, '.nojekyll'), '\n', 'utf8');

console.log(`Built static web console to ${DIST_DIR} (${FILES.length} assets + .nojekyll)`);
