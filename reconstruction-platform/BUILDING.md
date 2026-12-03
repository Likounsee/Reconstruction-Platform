# Build and CI

The GitHub Actions cross-build is configured to run on pushes to `main` and pull requests touching this project. The workspace currently contains the Footprints, Save Crypto and validation CLI crates. Rust formatting is applied before tests. The Windows target is cross-compiled with cargo-xwin on Ubuntu.

No CI result is considered successful until the workflow reports a completed green run.
