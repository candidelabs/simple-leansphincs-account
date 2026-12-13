#!/usr/bin/env bash
# Tests against a local ERC-4337 bundler: user operations of leanSPHINCS simple accounts are sent to the
# Voltaire bundler (Candide), which checks the validation rules of ERC-4337 (ERC-7562: the opcodes and the storage
# that the validation of a user operation may use) before it includes them, on a local geth chain.
#
#     test/bundler/run.sh            # needs Docker, Foundry, curl and python3
#     KEEP=1 test/bundler/run.sh     # leaves the containers running afterwards
#
# The keys below are the well-known ones of the "test test ... junk" mnemonic: for a local chain only.
set -euo pipefail
cd "$(dirname "$0")/../.."

NODE=http://127.0.0.1:18545
BUNDLER=http://127.0.0.1:13000/rpc
COMPOSE=(docker compose -f test/bundler/docker-compose.yaml)

ENTRY_POINT=0x433709009B8330FDa32311DF1C2AFA402eD8D009
RECIPIENT=0x000000000000000000000000000000000000bEEF
# the account the bundler sends its transactions from, and the one that deploys here
BUNDLER_ACCOUNT=0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266
DEPLOYER=0x70997970C51812dc3A010C7d01b50e0d17dc79C8
DEPLOYER_KEY=0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d
# the deterministic deployment proxy (Arachnid's): its deployer, its address, and its presigned creation
PROXY_DEPLOYER=0x3fAB184622Dc19b6109349B94811493BF2a45362
PROXY=0x4e59b44847b379578588920cA78FbF26c0B4956C
PROXY_TRANSACTION=0xf8a58085174876e800830186a08080b853604580600e600039806000f350fe7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f58015156039578182fd5b8082525050506014600cf31ba02222222222222222222222222222222222222222222222222222222222222222a02222222222222222222222222222222222222222222222222222222222222222

failures=0

step() { printf '\n==> %s\n' "$*"; }

rpc() { # url method params(JSON array)
    curl -sS -X POST -H 'content-type: application/json' \
        --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$2\",\"params\":$3}" "$1"
}

field() { # prints a field of the JSON on the standard input, or nothing: field result | field error.message
    python3 -c '
import json, sys
value = json.load(sys.stdin)
for name in sys.argv[1].split("."):
    value = value.get(name) if isinstance(value, dict) else None
if value is not None:
    print(value if isinstance(value, str) else json.dumps(value))
' "$1"
}

has_code() { [ "$(cast code "$1" --rpc-url "$NODE")" != "0x" ]; }

wait_for() { # description command...
    local what=$1 start=$SECONDS
    shift
    until "$@" > /dev/null 2>&1; do
        if [ $((SECONDS - start)) -gt 180 ]; then
            echo "timeout waiting for $what" >&2
            exit 1
        fi
        sleep 1
    done
}

bundler_ready() { rpc "$BUNDLER" eth_supportedEntryPoints '[]' | grep -qi "${ENTRY_POINT#0x}"; }

cleanup() {
    if [ "${KEEP:-0}" != 1 ]; then
        step "Shutting down"
        "${COMPOSE[@]}" down --volumes > /dev/null 2>&1 || true
    fi
}
trap cleanup EXIT

# Sends the user operation of a scenario to the bundler, and checks that it is included and succeeds, or, with
# `refused`, that the bundler refuses it.
scenario() { # name included|refused
    local name=$1 expected=$2 response hash receipt account before start
    step "Scenario $name (expected: $expected)"
    forge script test/bundler/UserOp.s.sol --sig 'run(string)' "$name" --rpc-url "$NODE" --broadcast \
        --private-key "$DEPLOYER_KEY" > build/bundler/script.log 2>&1 || { cat build/bundler/script.log; exit 1; }
    account=$(cat build/bundler/account.txt)
    before=$(cast balance "$RECIPIENT" --rpc-url "$NODE")

    response=$(rpc "$BUNDLER" eth_sendUserOperation "[$(cat build/bundler/userop.json),\"$ENTRY_POINT\"]")
    hash=$(echo "$response" | field result)

    if [ "$expected" = refused ]; then
        if [ -z "$hash" ]; then
            echo "ok: refused by the bundler: $(echo "$response" | field error.message)"
        else
            echo "FAILED: the bundler accepted the user operation $hash"
            failures=$((failures + 1))
        fi
        return
    fi

    if [ -z "$hash" ]; then
        echo "FAILED: refused by the bundler: $(echo "$response" | field error.message)"
        failures=$((failures + 1))
        return
    fi
    start=$SECONDS
    while :; do
        receipt=$(rpc "$BUNDLER" eth_getUserOperationReceipt "[\"$hash\"]" | field result)
        [ -n "$receipt" ] && break
        if [ $((SECONDS - start)) -gt 60 ]; then
            echo "FAILED: the user operation $hash was not included"
            failures=$((failures + 1))
            return
        fi
        sleep 1
    done
    if [ "$(echo "$receipt" | field success)" != true ] || ! has_code "$account" \
        || { [ "$name" != replace-key ] && [ "$(cast balance "$RECIPIENT" --rpc-url "$NODE")" = "$before" ]; }; then
        echo "FAILED: the user operation $hash did not succeed: $receipt"
        failures=$((failures + 1))
        return
    fi
    echo "ok: included, account $account, gas used $(cast to-dec "$(echo "$receipt" | field actualGasUsed)")"
}

mkdir -p build/bundler

step "Starting the chain and the bundler"
"${COMPOSE[@]}" up -d geth bundler
# Voltaire v3.1.3 compares the addresses of a trace, which are lowercase, with the address of the sender creator of
# the EntryPoint v0.9 in mixed case: it fails ("Unexpected Error") on every user operation of that EntryPoint that
# creates its account. Until a release has that corrected, it is corrected here.
"${COMPOSE[@]}" exec -T bundler sed -i 's/0x0A630a99Df908A81115A3022927Be82f9299987e/0x0a630a99df908a81115a3022927be82f9299987e/' \
    /app/voltaire_bundler/validation/tracer_manager.py
"${COMPOSE[@]}" restart bundler > /dev/null
wait_for "the chain" cast block-number --rpc-url "$NODE"

step "Funding the accounts"
developer=$(rpc "$NODE" eth_accounts '[]' | python3 -c 'import json, sys; print(json.load(sys.stdin)["result"][0])')
for account in "$DEPLOYER" "$BUNDLER_ACCOUNT" "$PROXY_DEPLOYER"; do
    # retried: a chain that has just started answers "transaction indexing is in progress" for a moment
    wait_for "the funding of $account" cast send "$account" --value 100ether --unlocked --from "$developer" --rpc-url "$NODE"
done

step "Deploying the contracts"
has_code "$PROXY" || cast publish "$PROXY_TRANSACTION" --rpc-url "$NODE" > /dev/null
has_code "$PROXY" || { echo "the deterministic deployment proxy is not deployed" >&2; exit 1; }
if ! has_code "$ENTRY_POINT"; then
    # the salt and the creation code of the EntryPoint v0.9 of Ethereum mainnet
    creation=$(python3 -c 'import json; e = json.load(open("test/fixtures/entrypoint-v0.9.json")); print(e["salt"] + e["creationCode"][2:])')
    cast send "$PROXY" "$creation" --gas-limit 10000000 --private-key "$DEPLOYER_KEY" --rpc-url "$NODE" > /dev/null
fi
has_code "$ENTRY_POINT" || { echo "the EntryPoint is not at its canonical address" >&2; exit 1; }
forge script test/bundler/Deploy.s.sol --rpc-url "$NODE" --broadcast --private-key "$DEPLOYER_KEY" > build/bundler/script.log 2>&1 \
    || { cat build/bundler/script.log; exit 1; }
cat build/bundler/deployment.json

step "Waiting for the bundler"
wait_for "the bundler" bundler_ready

# What a bundler has to accept: an account created by its first user operation, and the operations that follow.
scenario new-account included
scenario existing-account included
# What it has to refuse: the signature of a key that is not the account's.
scenario another-key refused
# The key of an account is replaced by a user operation: the key before signs no more, the new one does.
scenario replace-key included
scenario replaced-key refused
scenario new-key included

if [ "$failures" -gt 0 ]; then
    printf '\n%s scenario(s) FAILED\n' "$failures"
    exit 1
fi
printf '\nAll scenarios passed\n'
