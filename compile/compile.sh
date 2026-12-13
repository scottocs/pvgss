#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
for Name in PVETH PVUSDT FairSwap; do
    echo "Compiling $Name..."
    solc --via-ir --evm-version paris --optimize --optimize-runs 1 --abi --bin --bin-runtime \
        "./contract/$Name/$Name.sol" -o "./contract/$Name" --overwrite
    abigen --abi="./contract/$Name/$Name.abi" --bin="./contract/$Name/$Name.bin" \
        --pkg="$Name" --out="./contract/$Name/$Name.go"
done
