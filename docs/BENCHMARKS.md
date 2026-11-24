# Benchmarks & Comparison

## Running the Side-by-Side Benchmark

```bash
# Run Theresav Watcher benchmark on Node.js and Bun
node benchmarks/bench.mjs
bun benchmarks/bench.mjs

# Optional: install Chokidar and @parcel/watcher to run side-by-side in the same script
npm install --no-save chokidar @parcel/watcher
node benchmarks/bench.mjs
```

`benchmarks/bench.mjs` automatically detects `chokidar` and `@parcel/watcher` if installed and measures:
- Startup time (initial scan + native watch registration)
- Event detection latency
- Snapshot rescan time (`@theresav/watcher`)
- Process RSS memory delta
