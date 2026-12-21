import { readFileSync } from 'fs';
import path from 'node:path';

// This test checks that the source index.html contains the CSP meta tag.
test('source index.html contains CSP meta tag', () => {
  const srcIndex = readFileSync(path.resolve(__dirname, '..', 'index.html'), 'utf8');
  expect(srcIndex).toContain(
    `\u003cmeta http-equiv="Content-Security-Policy" content="default-src 'self'; connect-src 'self' ws: wss:; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'" /\u003e`
  );
});

// The WebAssembly core cannot be compiled without this; without it the page stays blank.
test('source index.html lets the browser compile WebAssembly', () => {
  const srcIndex = readFileSync(path.resolve(__dirname, '..', 'index.html'), 'utf8');
  expect(srcIndex).toContain("script-src 'self' 'wasm-unsafe-eval';");
});

// 'wasm-unsafe-eval' must not be widened to 'unsafe-eval', which would allow eval().
test('source index.html does not allow eval', () => {
  const srcIndex = readFileSync(path.resolve(__dirname, '..', 'index.html'), 'utf8');
  expect(srcIndex).not.toContain("'unsafe-eval'");
});

test('source index.html does not allow inline scripts', () => {
  const srcIndex = readFileSync(path.resolve(__dirname, '..', 'index.html'), 'utf8');
  expect(srcIndex).not.toMatch(/script-src[^;]*'unsafe-inline'/);
});