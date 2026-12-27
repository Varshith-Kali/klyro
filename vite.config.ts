import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'node:url';
import {configDefaults, defineConfig} from 'vitest/config';

const projectRoot = path.dirname(fileURLToPath(import.meta.url));

export default defineConfig(() => {
  let assetsOutputDir: string;
  return {
    plugins: [
      react(),
      tailwindcss(),
      // Copies src/assets into dist/ so root-relative URLs like
      // "/src/assets/images/..." (e.g. generate_image output) still resolve
      // in production builds. Do not remove.
      {
        name: 'copy-unbundled-src-assets',
        apply: 'build',
        configResolved(config) {
          assetsOutputDir = path.resolve(config.root, config.build.outDir);
        },
        closeBundle(error?: Error): void {
          if (error) {
            return;
          }
          const srcAssets = path.resolve(projectRoot, 'src/assets');
          const distAssets = path.resolve(assetsOutputDir, 'src/assets');
          if (fs.existsSync(assetsOutputDir) && fs.existsSync(srcAssets)) {
            fs.cpSync(srcAssets, distAssets, {recursive: true, force: true});
          }
        },
      },
    ],
    resolve: {
      alias: {
        '@': projectRoot,
      },
    },
    server: {
      host: '0.0.0.0',
      port: Number(process.env.PORT || 3000),
      strictPort: false,
      // HMR is disabled in AI Studio via DISABLE_HMR env var.
      // Do not modify—file watching is disabled to prevent flickering during agent edits.
      hmr: process.env.DISABLE_HMR !== 'true',
      // Disable file watching when DISABLE_HMR is true to save CPU during agent edits.
      watch: process.env.DISABLE_HMR === 'true' ? null : {},
    },
    preview: {
      host: '0.0.0.0',
      port: Number(process.env.PORT || 3000),
    },
    test: {
      // Archived release previews under evidence contain their own copies of the test suite.
      exclude: [...configDefaults.exclude, 'evidence/**'],
      // Integration tests exercise real HTTP, crypto, SQLite and filesystem
      // cleanup. Keep execution parallel but bounded for a 16 GB developer host.
      maxWorkers: 3,
      minWorkers: 2,
      // The parallel API integration tests exercise three external Python tools
      // per upload (including 8 concurrent uploads). Allow real cold-start cost
      // on Windows without hiding genuine hangs behind one-worker execution.
      testTimeout: 120_000,
      hookTimeout: 120_000,
    },
  };
});
