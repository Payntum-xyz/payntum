#!/usr/bin/env bash
# Fetches the Solidity dependencies into contracts/lib (not committed), pinned by commit.
# Run once before `forge build` / `forge test`.
#   forge-std v1.9.4
#   skalenetwork/mldsa-solidity 088fee22dcacfc788fbf79bcc1b62daf4f26a5cf (v1.0.0, MIT) - the ML-DSA verifier
#     with its own submodules at the commits it pins:
#     OpenZeppelin/openzeppelin-contracts acd4ff74de833399287ed6b31b4debf6b2b35527 (v5.2.0, MIT)
#     skalenetwork/pq-verifier-interface 6efa8e3eed3d89c301856e3fa8bb74b63eaa9f02 (MIT)
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p lib
fetch() { # repo commit dest
  if [ ! -d "$3" ]; then
    local tmp; tmp="$(mktemp -d)"
    curl -sfL "https://github.com/$1/archive/$2.tar.gz" | tar xz -C "$tmp"
    mv "$tmp"/*/ "$3"; rmdir "$tmp"
  fi
}
fetch foundry-rs/forge-std v1.9.4 lib/forge-std
fetch skalenetwork/mldsa-solidity 088fee22dcacfc788fbf79bcc1b62daf4f26a5cf lib/mldsa-solidity
rmdir lib/mldsa-solidity/lib/openzeppelin-contracts lib/mldsa-solidity/lib/pq-verifier-interface lib/mldsa-solidity/lib/forge-std 2>/dev/null || true
fetch OpenZeppelin/openzeppelin-contracts acd4ff74de833399287ed6b31b4debf6b2b35527 lib/mldsa-solidity/lib/openzeppelin-contracts
fetch skalenetwork/pq-verifier-interface 6efa8e3eed3d89c301856e3fa8bb74b63eaa9f02 lib/mldsa-solidity/lib/pq-verifier-interface
test -f lib/mldsa-solidity/LICENSE
echo "contracts/lib ready"
