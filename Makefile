# Assay: one target per stage. Every stage reads pinned inputs and writes hashed outputs.
.PHONY: help kit foundation base env test facts executor-context

KIT_REPO   := https://github.com/telegraphprotocol/telegraph-wasm-baseline.git
KIT_COMMIT := 1ed063e2f0066cfaf0e124d66ec6a17b7a6121fd
FOUNDATION := https://github.com/telegraphprotocol/telegraph-foundation/releases/download/modernbert-base-lora16-v1
FOUNDATION_FILES := foundation.json tokenizer.json foundation_engine.wasm foundation_lora_fp32.onnx

help:
	@echo "kit         clone the official adapter kit at $(KIT_COMMIT)"
	@echo "foundation  download the pinned Foundation Model release and verify SHA256SUMS"
	@echo "base        the training base: ModernBERT-base weights (hash-checked) with the node's tokenizer"
	@echo "env         install the Python environment (uv)"
	@echo "test        run the test suite"
	@echo "facts       snapshot the vulnerability records (CISA KEV, FIRST EPSS, NVD)"

kit:
	@if [ ! -d kit/.git ]; then git clone -q $(KIT_REPO) kit; fi
	@git -C kit fetch -q origin && git -C kit checkout -q -f $(KIT_COMMIT)
	@# The kit's offline catalog lists VULNERABILITY_TRIAGE as hybrid; the node classes and tests it as judgment, and every
	@# package it has evaluated for the intent declares judgment. The patch corrects the offline builder only.
	@git -C kit apply ../kit-patches/vulnerability-triage-is-judgment.patch
	@# The trainer's closing hint names an undefined variable, so a finished run exits with an error.
	@git -C kit apply ../kit-patches/train-adapter-next-steps-variable.patch
	@cd kit && go build -o ../runs/bin/ ./cmd/adapterbuild ./cmd/adapterexec
	@echo "kit at $$(git -C kit rev-parse HEAD) + kit-patches, tools in runs/bin"

foundation:
	@mkdir -p foundation
	@cd foundation && curl -fsSL -O $(FOUNDATION)/SHA256SUMS
	@cd foundation && for f in $(FOUNDATION_FILES); do [ -f $$f ] || curl -fsSL -O $(FOUNDATION)/$$f; done
	@cd foundation && shasum -a 256 -c --ignore-missing SHA256SUMS

# The kit's exporter refuses a run whose tokenizer is not the node's, so training loads ModernBERT-base's weights with
# the foundation's tokenizer.json beside them.
BASE_SHA256 := 340ac08b74eef0d7bdec2d7981a6a3d4249bf0e6aab60634b72ad02c2b8023a9
base: foundation
	@uv run python -c "from huggingface_hub import snapshot_download as d; print(d('answerdotai/ModernBERT-base', allow_patterns=['config.json', 'model.safetensors', 'tokenizer_config.json', 'special_tokens_map.json']))" > runs/.base-snapshot
	@mkdir -p runs/base/ModernBERT-base
	@cp -L $$(cat runs/.base-snapshot)/config.json $$(cat runs/.base-snapshot)/model.safetensors $$(cat runs/.base-snapshot)/tokenizer_config.json $$(cat runs/.base-snapshot)/special_tokens_map.json runs/base/ModernBERT-base/
	@cp foundation/tokenizer.json runs/base/ModernBERT-base/tokenizer.json
	@echo "$(BASE_SHA256)  runs/base/ModernBERT-base/model.safetensors" | shasum -a 256 -c

env:
	uv sync

test:
	uv run pytest -q

facts:
	uv run python -m assay.domains.vuln_triage.facts.snapshot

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
