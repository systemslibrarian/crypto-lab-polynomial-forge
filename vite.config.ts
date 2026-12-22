import { defineConfig, configDefaults } from 'vitest/config'
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

// base must match the GitHub Pages project subpath:
// https://systemslibrarian.github.io/crypto-lab-polynomial-forge/
export default defineConfig({
  worker: { format: 'es' as const },
  plugins: [
    pyodideAssets(),
    pythonKit({ directory: 'python', fileName: 'polynomial-forge-python-kit.zip', prefix: 'polynomial-forge-python-kit' }),
  ],
  base: '/crypto-lab-polynomial-forge/',
  build: { target: 'es2022' },
  test: {
    // Colocated unit tests only; the Playwright specs in e2e/ are not Vitest specs.
    include: ['src/**/*.test.ts'],
    exclude: [...configDefaults.exclude, 'e2e/**'],
    // The BLS12-381 KAT suite runs 122 upstream vectors, each a pairing check.
    testTimeout: 120_000,
  },
})
