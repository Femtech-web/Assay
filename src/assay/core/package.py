"""From a trained run to a registrable package: export, build check, and the record of what was built.

The trainer re-saves the tokenizer into the adapter folder with its last truncation setting, so the saved file's bytes
differ from the node's even though every token id is the same. Before export, the saved tokenizer is compared with the
node's: if the only differences are those runtime settings, the node's exact file takes its place; anything else stops.

python -m assay.core.package --run runs/<name> --intent VULNERABILITY_TRIAGE --out packages/<version>
"""
from __future__ import annotations

import argparse
import json
import shutil
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
FOUNDATION = ROOT / "foundation"
NODE_TOKENIZER = FOUNDATION / "tokenizer.json"
RUNTIME_ONLY = {"truncation", "padding"}


def restore_node_tokenizer(adapter: Path) -> None:
    saved_path = adapter / "tokenizer.json"
    saved, node = json.loads(saved_path.read_text()), json.loads(NODE_TOKENIZER.read_text())
    differing = {k for k in saved.keys() | node.keys() if saved.get(k) != node.get(k)}
    if differing - RUNTIME_ONLY:
        raise SystemExit(f"the run's tokenizer differs from the node's in {sorted(differing - RUNTIME_ONLY)}: not exporting")
    shutil.copyfile(NODE_TOKENIZER, saved_path)


def canonicalize(package: Path) -> None:
    """Rewrites the header with its metadata keys sorted. The safetensors writer emits metadata from an unordered map,
    so two exports of one adapter differ only in that order; sorted, the same adapter always gives the same bytes and
    the same keccak. The header keeps its length, so every tensor offset is unchanged."""
    raw = package.read_bytes()
    (n,) = struct.unpack("<Q", raw[:8])
    header = json.loads(raw[8:8 + n])
    header["__metadata__"] = dict(sorted(header["__metadata__"].items()))
    text = json.dumps(header, separators=(",", ":")).encode()
    if len(text) > n:
        raise SystemExit("canonical header is longer than the original: not rewriting")
    package.write_bytes(raw[:8] + text + b" " * (n - len(text)) + raw[8 + n:])


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--run", type=Path, required=True)
    p.add_argument("--intent", required=True)
    p.add_argument("--max-tokens", type=int, default=512)
    p.add_argument("--out", type=Path, required=True)
    a = p.parse_args()
    adapter = (a.run / "adapter").resolve()
    out = a.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    package = out / f"{a.intent}.safetensors"

    restore_node_tokenizer(adapter)
    subprocess.run([sys.executable, "-m", "float_runtime.export_adapter", "--adapter", str(adapter), "--intent", a.intent,
                    "--class", "judgment", "--foundation", str(FOUNDATION / "foundation.json"),
                    "--max-tokens", str(a.max_tokens), "--out", str(package)], cwd=ROOT / "kit", check=True)
    canonicalize(package)
    built = subprocess.run([str(ROOT / "runs/bin/adapterbuild"), "lora", "--intent", a.intent, "--package", str(package),
                            "--foundation", str(FOUNDATION / "foundation.json"),
                            "--foundation-onnx", str(FOUNDATION / "foundation_lora_fp32.onnx"),
                            "--engine", str(FOUNDATION / "foundation_engine.wasm")],
                           cwd=ROOT / "kit", check=True, capture_output=True, text=True)
    record = json.loads(built.stdout.strip().splitlines()[-1])
    if (a.run / "result.json").exists():
        shutil.copyfile(a.run / "result.json", out / "train-result.json")
    print(json.dumps({k: record[k] for k in ("intent", "class", "keccak256", "sha256", "bytes")}))


if __name__ == "__main__":
    main()
