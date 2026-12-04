<div align="center">

# Assay

**A judge for vulnerability answers, trained on the record.**

### An Evaluator adapter for Telegraph's `VULNERABILITY_TRIAGE` intent: given two answers to "what is this CVE's CVSS score?", it scores the one that matches NVD's record higher.

[Results](#results) · [Verify it](#verify-it) · [How it works](#how-it-works) · [Limits](#limits) · [Registration 335](https://devnode.telegraphprotocol.com/engine/validator/v1/wasm/335) · [Telegraph docs](https://anjoman.ai/docs)

![Version](https://img.shields.io/badge/version-v5-4b7bec)
![Tests](https://img.shields.io/badge/tests-19%20passing-2e9e6b)
![Foundation](https://img.shields.io/badge/foundation-MiniCheck--DeBERTa--v3--Large%20·%20lora--v2-555)
![Telegraph](https://img.shields.io/badge/Telegraph-registration%20335-6b4fbb)

**Telegraph Hackathon Season II:** Evaluators

</div>

> **Status.** Assay v5 is registered on Telegraph as Evaluator 335. It scores 86.2% on 4,227 held-out pairs, but the node's public check rejected it: 7 of 15 public pairs ordered correctly, against a floor of 11. No Evaluator has passed this intent yet. Of 17 registrations from three authors, three reached the hidden round, and the best scored 69.0% against a 70% floor ([snapshot, 4 December](docs/results/vulnerability-triage-field-2026-12-04.json)). This repository is the full, reproducible record of how Assay was built and measured.

## Why this intent

`VULNERABILITY_TRIAGE` asks Miners for one fact about a CVE: its CVSS v3.1 base score as NVD publishes it. It is one of the most widely served intents on Telegraph: 41 Miners were scored on it on 25 November. Telegraph decides which of two answers is better with an Evaluator, a small adapter on a shared Foundation Model that scores the better answer higher. Whoever holds the champion seat judges every answer the intent receives.

The wrong answers are easy to give and hard to spot. A CVE usually carries several scores: NVD's v3.1 score, an older v2 score, sometimes a v4 score, the reporting vendor's own (CNA) score, and an EPSS exploit probability. Each one looks like a plausible answer. We requested 100 answers from five Miners on 20 CVEs through Telegraph's escrow ([record](data/miner-answers/2026-11-25/manifest.json)). Of the 83 delivered, 51 gave NVD's score, 8 gave no score, and 24 answered about something else.

A judge for this intent has to know which number is right, not just which answer reads better.

## How it works

1. **Every pair is grounded in a dated record.** A facts snapshot of 17,830 CVEs ([manifest](data/facts/2026-11-26-wide/manifest.json)) covers every CVE in CISA's Known Exploited Vulnerabilities catalog, plus CVEs outside it sampled evenly across severity and EPSS bands. Each CVE carries NVD's scores, vectors and descriptions and its FIRST EPSS probability. Each source's URL, SHA-256 and retrieval time are recorded.
2. **Assay does the CVSS arithmetic itself.** A CVSS v3.x calculator written from the FIRST specification reproduces all 24,130 v3.x scores in the snapshot. A score, its severity and its vector therefore always agree, and a fault can break exactly one of them.
3. **The wrong answers are the mistakes real answers make.** There are 14 faults:
   - a shifted score
   - the v2, v4 or CNA score instead of NVD's v3.1
   - the EPSS probability given as a score
   - a score written as a percentage
   - another CVE's record
   - the same product's other CVE
   - a severity that disagrees with the score
   - a vector that disagrees with the score
   - no score at all
   - a self-contradiction
   - an answer about something else
   - another CVE's description with the right score

   Both answers in a pair share the same style, fields and number format, so the worse one differs only in what it claims.
4. **The test is kept honest.** Pairs are split by CVE, so no test CVE appears in training. The kit's dataset gate confirms no shortcut solves the set: picking the longer answer scores 50.8%, a bag-of-words probe 62.5%, and 0.48% of test negatives appear in training.
5. **Training uses the official kit, unchanged.** Telegraph's adapter kit trains a rank-16 LoRA on MiniCheck-DeBERTa-v3-Large, with its own trainer, loss and gates. The only addition is Apple's GPU (MPS) as a training device.
6. **Everything the node checks is checked before registering.** The package's keccak256 must match the bytes served at its URL. Assay's executor must score 15 held-out pairs, echo the identity fields, and match a local executor bit for bit. Only then is `registerWasm` sent.

```
NVD feeds + CISA KEV + FIRST EPSS ──► facts snapshot (17,830 CVEs, hashed sources)
                                          │
                       14 faults + CVSS calculator + renderer (same style for both answers)
                                          │
                                          ▼
                 preference pairs, split by CVE ──► kit dataset gate (no shortcut solves it)
                                          │
                                          ▼
            official kit trainer on MiniCheck-DeBERTa-v3-Large (LoRA rank 16, q/v) ──► held-out evaluation
                                          │
                                          ▼
          export (lora-v2, class hybrid) ──► adapterbuild --score on the node's WASM engine ──► keccak256
                                          │
                                          ▼
     executor on Cloudflare Containers ──► preflight: hash, 15 pairs, bit-identical ──► registerWasm on Sepolia
```

## Results

| Version | Foundation and adapter | Held-out pairwise accuracy | On Telegraph |
| --- | --- | --- | --- |
| v1 | ModernBERT-base, lora-v1, rank 8 | 76.1% (v3 test, 1,225 pairs) | not registered |
| v2 | ModernBERT-base, lora-v1, rank 16 | 78.4% (v3 test) | [257](https://devnode.telegraphprotocol.com/engine/validator/v1/wasm/257): public check 10/15 |
| v3 | ModernBERT-base, lora-v1, rank 16, 384 tokens | 82.0% (v3 test) | [260](https://devnode.telegraphprotocol.com/engine/validator/v1/wasm/260): public check 9/15 |
| v4 | ModernBERT-base, lora-v1, 23,772 training pairs | 83.5% (v4 test, 4,227 pairs) | not registered: Telegraph moved Evaluators to MiniCheck on 28 November |
| **v5** | **MiniCheck-DeBERTa-v3-Large, lora-v2, rank 16** | **86.2% (v5 test, 4,227 pairs)** | [**335**](https://devnode.telegraphprotocol.com/engine/validator/v1/wasm/335): our preflight 14/15, the node's public check 7/15 |

v5's training record is [`packages/v5/train-result.json`](packages/v5/train-result.json). Every registered package sits beside its manifest, and the node's own records of our registrations are in [`docs/results/registrations.json`](docs/results/registrations.json).

**What the public check showed.** Accuracy on our own held-out pairs rose with every version, but it did not carry over to the node's public pairs. Those are written by the pool's contributors, not by us. v5 is the strongest Assay on its own test and the weakest at the public check. Our pairs teach a judge to read a whole answer against its question; the node's pairs evidently test something our data does not cover. Assay never reads or keeps public-check pairs (the executor logs no request bodies), so the node's verdict is all we know about them.

## Verify it

**The registered package is the one in this repository** (needs Foundry's `cast`):

```bash
curl -s https://assay-executor.truly-learning-app.workers.dev/packages/0xc84bf0b34dddaeadc25a5e06875453d59489e5f0623626cff7e21289e4f94525.safetensors | cast keccak
cast keccak < packages/v5/VULNERABILITY_TRIAGE.safetensors
# both: 0xc84bf0b34dddaeadc25a5e06875453d59489e5f0623626cff7e21289e4f94525
```

**The live executor answers as the node expects.** After `make env kit`, send it 15 held-out pairs and compare every score with a local executor on the same package:

```bash
make local-executor PACKAGE=packages/v5/VULNERABILITY_TRIAGE.safetensors &   # :8099
uv run python -m assay.core.executor --url https://assay-executor.truly-learning-app.workers.dev/runnable \
  --package packages/v5/VULNERABILITY_TRIAGE.safetensors --pairs data/pairs/v5/test.jsonl \
  --compare http://127.0.0.1:8099/runnable
```

It reports how many pairs were ordered correctly, whether the identity fields were echoed, and whether every score matched bit for bit. A batch of 30 texts takes about three minutes, because the reference executor scores one text at a time.

**The held-out accuracy reproduces.** This needs a trained run in `runs/v5` (from `make train`). It scores pairs with the kit's own rendering and reward, broken down by fault, question style and answer style:

```bash
kit-v2/.venv/bin/python -m assay.core.evaluate --run runs/v5 --pairs data/pairs/v5/test.records.jsonl --limit 200
```

## Quality checks

| Property | How it is enforced |
| --- | --- |
| Labels are right | Every pair is built from the record; the CVSS calculator reproduces all 24,130 v3.x scores in the snapshot |
| No leakage | Splits are made by CVE; 0.48% of test negatives appear in training, under the kit's limit |
| No shortcut | The kit's gate: longer-answer baseline 50.8%, surface probe 62.5%, 99.7% unique negatives |
| Same text as the node | The node's template `### Task: … ### Answer: …`, its pinned tokenizer and its 512-token cut |
| The package is what was registered | The package bytes are committed; its keccak256 matches the registration and the served file |
| The executor is the node's | Scores match a local `adapterexec` bit for bit; identity fields are echoed |
| Purchases are verified | Each paid answer must carry a receipt naming our signer and the signed amount; nothing is retried |
| Pool material stays private | The executor never logs request bodies; no public or hidden pair is read, stored or trained on |

19 tests cover the CVSS arithmetic, the facts parser and the core pipeline: `make test`.

## On Telegraph

| | |
| --- | --- |
| Registration | **335**, intent `VULNERABILITY_TRIAGE`, registered 30 November 2026 at 13:02 UTC, [tx `0x2b392cc5…1c4c53`](https://sepolia.etherscan.io/tx/0x2b392cc5c008d6441132c9bb5292f318be25e4ba839f0c87f3d995800c1c4c53) |
| Package | [`packages/v5/VULNERABILITY_TRIAGE.safetensors`](packages/v5/): keccak256 `0xc84bf0b3…4f94525`, 6,308,784 bytes, class hybrid, abi lora-v2 |
| Executor | `https://assay-executor.truly-learning-app.workers.dev/runnable`, on Cloudflare Containers |
| Registrant | `0x915B24a4828cE2352Ac65883335FE305B8aCB146` |
| Status | Rejected at the public check: 7 of 15 public pairs ordered correctly, below the 70% floor ([node record](docs/results/registrations.json)) |
| Earlier | 257 (v2) and 260 (v3), both rejected at the public check, at 10/15 and 9/15 |

## Limits

- **Transfer.** Held-out accuracy is measured on our own pairs. The public check shows it does not yet transfer to the pool's pairs, so Assay should not be read as an 86% judge of real traffic.
- **Real answers.** The 32 pairs built from bought Miner answers are easy: their wrong answers either have no score or answer something else, and picking the longer answer sorts them too. They show the adapter works on real text, not that it judges hard cases.
- **Scope.** Assay judges the score field the intent scores. It does not check exploitability, affected versions or fixes.
- **Speed.** The reference executor scores one text at a time (about 6 seconds each on the container), so a batch of 100 texts takes minutes.

## Build from source

Requirements: Python 3.12 with [uv](https://docs.astral.sh/uv/), Go 1.25, and Foundry's `cast` for keccak256.

```bash
make env kit      # Assay's environment, the official kit at a2f02cd with the MiniCheck release, tools in runs/bin-v2
make test         # 19 tests
make facts        # a fresh facts snapshot (the committed one is data/facts/2026-11-26-wide)
make train        # data/pairs/v5 into runs/v5: one epoch, about 8 hours on an M-series GPU
make package      # export, score with the node's WASM engine, print the keccak256
```

The base weights (`lytang/MiniCheck-DeBERTa-v3-Large` at revision `2f2d01a5`) load from the Hugging Face cache; the kit refuses any other model or revision.

| Command | What it does |
| --- | --- |
| `uv run python -m assay.domains.vuln_triage.generate --facts <snapshot> --n <pairs> --seed <n> --out data/pairs/<name>` | Builds preference pairs from a facts snapshot |
| `kit-v2/.venv/bin/python -m assay.core.evaluate --run runs/<name> --pairs data/pairs/<set>/test.records.jsonl` | Accuracy by fault, question style and answer style, with a bootstrap interval |
| `make executor-context PACKAGE=…`, then `npx wrangler deploy` in `deploy/executor` | Stages and deploys the executor with the package |
| `make local-executor PACKAGE=…`, then `make preflight PACKAGE=…` | Every check the node makes, without signing anything; add `--send` to `python -m assay.core.register` to register |
| `uv run python -m assay.core.watch --ids <id> --warm <executor>/warm` | Follows a registration to its decision and keeps the executor warm |
| `uv run python -m assay.domains.vuln_triage.collect …`, then `label` | Buys real Miner answers through escrow, under a spending cap, and labels them against the record |

Paid and signing commands read keys from the git-ignored `.secrets/` folder.

## Repository

```
src/assay/
  core/                  pairs, node text, training, evaluation, executor check, registration, escrow client
  domains/vuln_triage/   facts snapshot, CVSS calculator, faults, rendering, generation, real-answer labelling
data/
  facts/                 dated facts snapshots with source hashes
  pairs/                 v1 to v5 preference pairs and their records; real-2026-11-25 from bought answers
  miner-answers/         answers bought through Telegraph on 25 November, with receipts
packages/                every registered package (v2 and v3 lora-v1; v5 lora-v2) with its manifest
deploy/executor/         the executor image and Worker
docs/results/            the node's records of our registrations, and of every registration for the intent
docs/plan.md             the original plan (25 November), before the move to MiniCheck
tests/                   19 tests
```
