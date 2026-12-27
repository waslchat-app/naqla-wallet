import { build } from 'esbuild';
await build({
  entryPoints: ['src/browser/main.js'],
  bundle: true,
  minify: true,
  sourcemap: false,
  format: 'iife',
  target: ['es2020'],
  platform: 'browser',
  outfile: 'public/bundle.js',
  loader: { '.json': 'json' },
  define: { 'process.env.NODE_ENV': '"production"', global: 'globalThis' },
  logLevel: 'info',
});
