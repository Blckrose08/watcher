# Release & Publishing Guide

1. Update version in `Cargo.toml` and `packages/npm/package.json`.
2. Ensure all CI checks pass (`cargo test --workspace`, `cargo clippy`, Node.js & Bun integration/security tests).
3. Tag the release (`git tag v0.1.0 && git push origin v0.1.0`).
4. `.github/workflows/release.yml` builds native `.node` binaries for Linux x64/ARM64, macOS x64/ARM64, and Windows x64, and publishes `@theresav/watcher` to npm with `--provenance`.
