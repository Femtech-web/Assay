"""Registers a package on Telegraph only after everything the node will check has been checked here first.

Preflight, in order, all required:
1. the package's keccak256, computed locally, equals the keccak of the bytes served at --package-url;
2. the executor at --runnable-url scores a held-out batch of 15 pairs: identity echoed, at least 11 ordered, every
   score bit-identical to a local executor on the same package (--local-url);
3. the registrant has Sepolia ETH for gas and the 5 test-USDC bond (minting it if short, since the test token allows it);
4. the hash is not already registered by this address.
Then: approve the bond, registerWasm, and print the registration id from the WasmRegistered event.

python -m assay.core.register --keyfile .secrets/assay-registrar.json --package packages/<v>/<INTENT>.safetensors \\
    --package-url https://.../<keccak>.safetensors --runnable-url https://.../runnable --local-url http://127.0.0.1:8099/ \\
    --pairs data/pairs/<set>/test.jsonl [--send]
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

import httpx
from eth_account import Account
from eth_hash.auto import keccak

from .net import pin_dns

RPC = "https://ethereum-sepolia-rpc.publicnode.com"
DIAMOND = "0x72a70e949362670Bf8bceAd24eFC5b8f950aa08b"
USDC = "0xcc194e1a843B658526D0D5C431f670028582Ae17"
BOND = 5_000_000
NODE = "https://devnode.telegraphprotocol.com"


def cast(*args: str) -> str:
    return subprocess.run(["cast", *args, "--rpc-url", RPC], capture_output=True, text=True, check=True).stdout.strip()


def send(key: str, *args: str) -> str:
    """One transaction, retried when the load-balanced public RPC answers from a node that hasn't seen our last one."""
    for attempt in range(3):
        done = subprocess.run(["cast", "send", *args, "--rpc-url", RPC, "--private-key", key, "--json"],
                              capture_output=True, text=True, check=False)
        if done.returncode == 0:
            break
        print(f"send attempt {attempt + 1} failed: {done.stderr.strip()[-300:]}", flush=True)
        time.sleep(10)
    else:
        raise SystemExit("transaction not sent after 3 attempts")
    receipt = json.loads(done.stdout)
    if receipt.get("status") not in ("0x1", 1, "1"):
        raise SystemExit(f"transaction failed: {receipt.get('transactionHash')}")
    return receipt["transactionHash"]


def main() -> None:
    sys.stdout.reconfigure(line_buffering=True)
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--keyfile", type=Path, required=True)
    p.add_argument("--package", type=Path, required=True)
    p.add_argument("--intent", default="VULNERABILITY_TRIAGE")
    p.add_argument("--package-url", required=True)
    p.add_argument("--runnable-url", required=True)
    p.add_argument("--local-url", required=True)
    p.add_argument("--pairs", type=Path, required=True)
    p.add_argument("--send", action="store_true", help="without it, only the preflight runs")
    a = p.parse_args()

    pin_dns(urlparse(NODE).hostname, urlparse(a.package_url).hostname)
    key = json.loads(a.keyfile.read_text())["private_key"]
    me = Account.from_key(key).address
    local = "0x" + keccak(a.package.read_bytes()).hex()
    served = "0x" + keccak(httpx.get(a.package_url, timeout=120, follow_redirects=False).raise_for_status().content).hex()
    if served != local:
        raise SystemExit(f"the package URL serves {served}, not {local}")
    print(f"1. package {local} served unchanged at {a.package_url}")

    check = subprocess.run([sys.executable, "-m", "assay.core.executor", "--url", a.runnable_url, "--package", str(a.package),
                            "--pairs", str(a.pairs), "--compare", a.local_url], capture_output=True, text=True, check=False)
    report = json.loads(check.stdout[check.stdout.index("{"):]) if "{" in check.stdout else {}
    ordered = int(str(report.get("ordered", "0/15")).split("/")[0])
    if check.returncode or not report.get("bit_identical") or ordered < 11:
        raise SystemExit(f"executor preflight failed: {report or check.stderr[-400:]}")
    print(f"2. executor ordered {report['ordered']}, identities echoed, bit-identical to local, {report['seconds']}s")

    eth = int(cast("balance", me))
    usdc = int(cast("call", USDC, "balanceOf(address)(uint256)", me).split()[0])
    if eth < 3 * 10**15:
        raise SystemExit(f"{me} has {eth / 1e18:.4f} Sepolia ETH; it needs about 0.003 for gas")
    print(f"3. registrant {me}: {eth / 1e18:.4f} ETH, {usdc / 1e6:.2f} test USDC")

    mine = httpx.get(f"{NODE}/engine/validator/v1/addresses/{me}/wasm", timeout=30).json()
    if local.removeprefix("0x") in json.dumps(mine).lower():
        raise SystemExit("this address already registered this exact package")
    print("4. not registered yet")

    if not a.send:
        print("preflight passed; rerun with --send to register")
        return
    if usdc < BOND:
        print("mint:", send(key, USDC, "mint(address,uint256)", me, str(BOND - usdc)))
    print("approve:", send(key, USDC, "approve(address,uint256)", DIAMOND, str(BOND)))
    tx = send(key, DIAMOND, "registerWasm(bytes32,string,string,address,string)", local, a.package_url, a.intent, me,
              a.runnable_url)
    logs = json.loads(cast("receipt", tx, "--json"))["logs"]
    topic = "0x" + keccak(b"WasmRegistered(uint256,address,bytes32,string,bytes32,string,address,string)").hex()
    registration = next(int(log["topics"][1], 16) for log in logs if log["topics"][0] == topic)
    print(json.dumps({"registration_id": registration, "tx": tx, "package": local,
                      "status": f"{NODE}/engine/validator/v1/wasm/{registration}"}))


if __name__ == "__main__":
    main()
