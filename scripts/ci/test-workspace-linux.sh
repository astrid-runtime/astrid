#!/usr/bin/env bash

set -euo pipefail

# The default workspace tests do not enable the optional storage keychain.
cargo test --locked -p astrid-storage --lib --features keychain 'secret::linux_keychain::tests::'
cargo test --workspace --locked
