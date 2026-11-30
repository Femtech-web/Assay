# The node's remote check runs here: the kit's reference executor (unmodified, kit a2f02cd), the MiniCheck 512
# release (minicheck-deberta-v3-large-512-v1, pinned by sha256) and the one package being registered.
# `make executor-context` stages the files. The executor links Wasmtime through CGO, so it is built for linux/amd64 here.
FROM --platform=linux/amd64 golang:1.25.7-bookworm AS build
COPY context/kit /kit
WORKDIR /kit
RUN CGO_ENABLED=1 go build -trimpath -o /adapterexec ./cmd/adapterexec

FROM --platform=linux/amd64 gcr.io/distroless/cc-debian12:nonroot
COPY --from=build --chmod=0555 /adapterexec /adapterexec
COPY --chmod=0444 context/foundation/foundation.json context/foundation/foundation.onnx context/foundation/foundation.onnx.data context/foundation/foundation_engine.wasm context/foundation/tokenizer.json /foundation/
COPY --chmod=0444 context/package.safetensors /package/adapter.safetensors
ENV FOUNDATION_MODEL_PATH=/foundation/foundation.json \
    FOUNDATION_MODEL_HASH=675c4647469e021e184631ad5bf2b68ca518fcdc192100eee439a420a757300c \
    FOUNDATION_MODEL_VERSION=minicheck-deberta-v3-large \
    FOUNDATION_ENGINE_WASM_PATH=/foundation/foundation_engine.wasm \
    FOUNDATION_ENGINE_WASM_HASH=7927d9c857e575ac21b3f2a7b6d5b2fa0d1af8f2c8dd68ef75078ff56ef9a5e8
EXPOSE 8080
ENTRYPOINT ["/adapterexec", "--package", "/package/adapter.safetensors", "--listen", "0.0.0.0:8080"]
