# Assay: one target per stage. Every stage reads pinned inputs and writes hashed outputs.
.PHONY: help env kit test facts train package executor-context local-executor preflight

KIT_REPO   := https://github.com/telegraphprotocol/telegraph-wasm-baseline.git
KIT_COMMIT := a2f02cd52bff4e2969d5db01658806a2daa22cf5
ENGINE_SHA256 := 7927d9c857e575ac21b3f2a7b6d5b2fa0d1af8f2c8dd68ef75078ff56ef9a5e8
INTENT  := VULNERABILITY_TRIAGE
PAIRS   ?= data/pairs/v5
RUN     ?= runs/v5
KITPY   := kit-v2/.venv/bin/python
EXECUTOR ?= https://assay-executor.truly-learning-app.workers.dev

help:
	@echo "env               install Assay's own environment (uv)"
	@echo "kit               the official kit at $(KIT_COMMIT), the MiniCheck 512 release, adapterbuild/adapterexec, the kit's venv"
	@echo "test              run the test suite"
	@echo "facts             snapshot the vulnerability records (CISA KEV, FIRST EPSS, NVD)"
	@echo "train             train on PAIRS=$(PAIRS) into RUN=$(RUN) (MPS when available)"
	@echo "package           export RUN as a lora-v2 package and score it with the node's engine"
	@echo "executor-context  stage the executor image for PACKAGE=<.safetensors>"
	@echo "local-executor    the node's executor, locally on :8099, for PACKAGE=<.safetensors>"
	@echo "preflight         every check the node makes, against EXECUTOR=$(EXECUTOR), without registering"

env:
	uv sync

kit:
	@if [ ! -d kit-v2/.git ]; then git clone -q $(KIT_REPO) kit-v2; fi
	@git -C kit-v2 fetch -q origin && git -C kit-v2 checkout -q -f $(KIT_COMMIT)
	@cd kit-v2 && ./scripts/download-foundation.sh foundation
	@mkdir -p runs/bin-v2 && cd kit-v2 && go build -o ../runs/bin-v2/ ./cmd/adapterbuild ./cmd/adapterexec
	@[ -x $(KITPY) ] || uv venv -q --python 3.12 kit-v2/.venv
	@uv pip install -q --python $(KITPY) -r kit-v2/requirements.txt && uv pip install -q --python $(KITPY) -e . --no-deps
	@echo "kit at $$(git -C kit-v2 rev-parse HEAD), tools in runs/bin-v2"

test:
	uv run pytest -q

facts:
	uv run python -m assay.domains.vuln_triage.facts.snapshot

# One epoch of 23,771 pairs takes about 8 hours on an M-series GPU; caffeinate keeps the machine awake.
train:
	caffeinate -i $(KITPY) -m assay.core.train --device mps --kit kit-v2 -- --intent $(INTENT) \
	  --data $(PAIRS)/train.jsonl --test-data $(PAIRS)/test.jsonl --out $(RUN) \
	  --epochs 1 --max-length 512 --lora-rank 16 --lora-alpha 32 --lr 2e-4

package:
	$(KITPY) kit-v2/tools/minicheck/export_adapter.py --peft $(RUN)/adapter --manifest kit-v2/foundation/foundation.json \
	  --class hybrid --intent $(INTENT) --max-tokens 512 --out $(RUN)/$(INTENT).safetensors
	runs/bin-v2/adapterbuild lora --intent $(INTENT) --package $(RUN)/$(INTENT).safetensors \
	  --foundation kit-v2/foundation/foundation.json --score --engine kit-v2/foundation/foundation_engine.wasm \
	  --engine-hash $(ENGINE_SHA256)
	@echo "keccak $$(cast keccak < $(RUN)/$(INTENT).safetensors)"

# Stages the executor image: the kit's source (built for linux/amd64 inside the image), the pinned MiniCheck release
# files, and PACKAGE.
executor-context:
	@test -n "$(PACKAGE)" || (echo "PACKAGE=<path to the .safetensors being registered>" && exit 1)
	@rm -rf deploy/executor/context && mkdir -p deploy/executor/context/foundation deploy/executor/public/packages
	@rsync -a --exclude .git --exclude .venv --exclude foundation --exclude runs kit-v2/ deploy/executor/context/kit/
	@cd kit-v2/foundation && shasum -a 256 -c SHA256SUMS >/dev/null
	@cp kit-v2/foundation/foundation.json kit-v2/foundation/foundation.onnx kit-v2/foundation/foundation.onnx.data kit-v2/foundation/foundation_engine.wasm kit-v2/foundation/tokenizer.json deploy/executor/context/foundation/
	@cp $(PACKAGE) deploy/executor/context/package.safetensors
	@rm -f deploy/executor/public/packages/*.safetensors
	@cp $(PACKAGE) deploy/executor/public/packages/$$(cast keccak < $(PACKAGE)).safetensors
	@echo "staged $(PACKAGE) keccak $$(cast keccak < deploy/executor/context/package.safetensors 2>/dev/null || echo '(cast missing)')"

# The executor the node calls, run locally on the same package: preflight compares the two bit for bit.
local-executor:
	@test -n "$(PACKAGE)" || (echo "PACKAGE=<path to the .safetensors being registered>" && exit 1)
	FOUNDATION_MODEL_PATH=kit-v2/foundation/foundation.json FOUNDATION_MODEL_HASH=675c4647469e021e184631ad5bf2b68ca518fcdc192100eee439a420a757300c \
	FOUNDATION_MODEL_VERSION=minicheck-deberta-v3-large FOUNDATION_ENGINE_WASM_PATH=kit-v2/foundation/foundation_engine.wasm \
	FOUNDATION_ENGINE_WASM_HASH=$(ENGINE_SHA256) runs/bin-v2/adapterexec --package $(PACKAGE) --listen 127.0.0.1:8099

# Without --send nothing is signed; add it (python -m assay.core.register ... --send) to register.
preflight:
	@test -n "$(PACKAGE)" || (echo "PACKAGE=<path to the .safetensors being registered>" && exit 1)
	uv run python -m assay.core.register --keyfile .secrets/assay-registrar.json --package $(PACKAGE) \
	  --package-url $(EXECUTOR)/packages/$$(cast keccak < $(PACKAGE)).safetensors \
	  --runnable-url $(EXECUTOR)/runnable --local-url http://127.0.0.1:8099/runnable --pairs $(PAIRS)/test.jsonl
