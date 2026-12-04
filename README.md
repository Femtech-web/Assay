<div align="center">

# Assay

**A judge for vulnerability answers, trained on the record.**

### An Evaluator adapter for Telegraph's `VULNERABILITY_TRIAGE` intent: given two answers to "what is this CVE's CVSS score?", it ranks the one that matches NVD's record higher.

[Results](#results) · [On Telegraph](#on-telegraph) · [Executor health](https://assay-executor.truly-learning-app.workers.dev/health) · [Registration 335](https://devnode.telegraphprotocol.com/engine/validator/v1/wasm/335) · [Telegraph docs](https://anjoman.ai/docs)

![Version](https://img.shields.io/badge/version-v5-4b7bec)
![Tests](https://img.shields.io/badge/tests-19%20passing-2e9e6b)
![Telegraph](https://img.shields.io/badge/Telegraph-registration%20335-6b4fbb)
![Foundation](https://img.shields.io/badge/foundation-MiniCheck--DeBERTa--v3--Large%20·%20lora--v2-555)

**Telegraph Hackathon Season II:** Evaluators

</div>

## The problem

`VULNERABILITY_TRIAGE` asks Miners one thing about a CVE: its CVSS v3.1 base score as NVD publishes it. It is one of the most widely served intents on Telegraph: 41 Miners were scored on it on 25 November. Telegraph decides which of their answers is better with an Evaluator, a small adapter on a shared Foundation Model that scores answers so the better one ranks higher. The intent has no champion Evaluator yet: all five registered for it so far, three of them ours, have been rejected.

The wrong answers are easy to give and hard to spot. A CVE usually carries several scores: NVD's v3.1 score, an older v2 score, sometimes a v4 score, the reporting vendor's own (CNA) score, and an EPSS exploit probability. Each looks like a plausible answer. We bought 83 answers from five Miners on 20 CVEs through Telegraph's escrow ([record](data/miner-answers/2026-11-25/manifest.json)): 51 gave NVD's score, 8 gave none, and 24 answered about something else entirely.

A judge for this intent has to know which number is the right one, not just which answer reads better.

## What Assay does

1. **Grounds every pair in a dated record.** A facts snapshot of 17,830 CVEs ([manifest](data/facts/2026-11-26-wide/manifest.json)): every CVE in CISA's Known Exploited Vulnerabilities catalog, plus unlisted CVEs sampled evenly across severity and EPSS bands, with NVD's scores, vectors and descriptions and FIRST EPSS. Each source's URL, SHA-256 and retrieval time are recorded.
2. **Does the CVSS arithmetic itself.** A CVSS v3.x calculator written from the FIRST specification reproduces all 24,130 v3.x scores in the snapshot, so a score, its severity and its vector are always consistent, and a fault can break exactly one of them.
3. **Writes the mistakes real answers make.** 14 faults, each a real error rather than noise: a shifted score, the v2, v4 or CNA score, EPSS as a score, a percentage, another CVE's record, the same product's other CVE, a severity or vector that disagrees with the score, no score, a self-contradiction, or an answer about something else. Both answers in a pair are written in the same style, field set and number format, so the worse one differs only in what it claims.
4. **Keeps the test honest.** Pairs are split by CVE, so no test CVE is ever seen in training. Before training, the kit's dataset gate checks the set cannot be solved by a shortcut: picking the longer answer scores 50.8%, a bag-of-words probe 62.5%, and 0.48% of test negatives appear in training.
5. **Trains with the official kit, unchanged.** Telegraph's adapter kit and its trainer, loss and gates, on MiniCheck-DeBERTa-v3-Large with a rank-16 LoRA. The only addition is Apple's GPU (MPS) as a training device.
6. **Checks everything the node checks before registering.** The package's keccak256 matches the bytes served at its URL; Assay's own executor scores 15 held-out pairs, echoes the identity fields, and matches a local executor bit for bit; only then is `registerWasm` sent.

## Results

| Version | Foundation and adapter | Held-out pairwise accuracy | On Telegraph |
| --- | --- | --- | --- |
| v1 | ModernBERT-base, lora-v1, rank 8 | 76.1% (v3 test, 1,225 pairs) | not registered |
| v2 | ModernBERT-base, lora-v1, rank 16 | 78.4% (v3 test) | [257](https://devnode.telegraphprotocol.com/engine/validator/v1/wasm/257): public check 10/15, below the 11/15 floor |
| v3 | ModernBERT-base, lora-v1, rank 16, 384 tokens | 82.0% (v3 test) | [260](https://devnode.telegraphprotocol.com/engine/validator/v1/wasm/260): public check 9/15 |
| v4 | ModernBERT-base, lora-v1, 23,772 training pairs | 83.5% (v4 test, 4,227 pairs) | not registered: Telegraph moved Evaluators to MiniCheck on 28 November |
| **v5** | **MiniCheck-DeBERTa-v3-Large, lora-v2, rank 16** | **86.2% (v5 test, 4,227 pairs)** | [**335**](https://devnode.telegraphprotocol.com/engine/validator/v1/wasm/335): our preflight 14/15, the node's public check 7/15 |

v5's training result is in [`packages/v5/train-result.json`](packages/v5/train-result.json) and v3's in [`packages/v3/train-result.json`](packages/v3/train-result.json); every registered package sits beside its manifest, and the node's own records of our registrations are in [`docs/results/registrations.json`](docs/results/registrations.json).

**What the public check showed.** Accuracy on our own held-out pairs rose with every version, but it did not carry over to the node's public pairs, which are written by the pool's contributors rather than by us. v5 is the strongest Assay on its own test and the weakest at the public check. Our pairs teach a judge to read a whole answer against its question; the node's pairs evidently test something our data does not cover. We do not read or keep public-check pairs (the executor logs no request bodies), so we cannot say more about them than the node's verdict.

## Try it

The executor is live and answers exactly as the node's remote check expects. From a clone with `make env kit`, send it 15 held-out pairs and compare every score with a local executor on the same package:

```bash
make local-executor PACKAGE=packages/v5/VULNERABILITY_TRIAGE.safetensors &   # :8099
uv run python -m assay.core.executor --url https://assay-executor.truly-learning-app.workers.dev/runnable \
  --package packages/v5/VULNERABILITY_TRIAGE.safetensors --pairs data/pairs/v5/test.jsonl \
  --compare http://127.0.0.1:8099/runnable
```

It reports how many pairs were ordered correctly, whether the identity fields were echoed, and whether every score matched bit for bit. A batch of 30 texts takes about three minutes, because the reference executor scores one text at a time.

Check that the registered package is the one in this repository:

```bash
curl -s https://assay-executor.truly-learning-app.workers.dev/packages/0xc84bf0b34dddaeadc25a5e06875453d59489e5f0623626cff7e21289e4f94525.safetensors | cast keccak
cast keccak < packages/v5/VULNERABILITY_TRIAGE.safetensors
# both: 0xc84bf0b34dddaeadc25a5e06875453d59489e5f0623626cff7e21289e4f94525
```

## How it works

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

| Module | Responsibility |
| --- | --- |
| [`src/assay/domains/vuln_triage/facts/`](src/assay/domains/vuln_triage/facts/) | The dated facts snapshot: sources, parsing, sampling |
| [`src/assay/domains/vuln_triage/`](src/assay/domains/vuln_triage/) | CVSS calculator, faults, rendering, pair generation, buying and labelling real Miner answers |
| [`src/assay/core/pairs.py`](src/assay/core/pairs.py), [`text.py`](src/assay/core/text.py) | Pair records, the split by CVE, and the node's text template and tokenizer |
| [`src/assay/core/train.py`](src/assay/core/train.py), [`evaluate.py`](src/assay/core/evaluate.py) | The kit's trainer with MPS; accuracy by fault, question style and answer style, with a bootstrap interval |
| [`src/assay/core/executor.py`](src/assay/core/executor.py), [`register.py`](src/assay/core/register.py), [`watch.py`](src/assay/core/watch.py) | The node's remote check run locally, preflight and registration, and following a registration to its decision |
| [`src/assay/core/telegraph.py`](src/assay/core/telegraph.py) | Paid asks on Telegraph's escrow, with every offer checked before anything is signed |
| [`deploy/executor/`](deploy/executor/) | The executor: the kit's `adapterexec` in a container behind a Worker that serves the package and never logs bodies |

## Checked

| Property | How it is enforced |
| --- | --- |
| Labels are right | Every pair is built from the record; the CVSS calculator reproduces all 24,130 v3.x scores in the snapshot |
| No leakage | Splits are made by CVE; 0.48% of test negatives appear in training, under the kit's limit |
| No shortcut | The kit's gate: longer-answer baseline 50.8%, surface probe 62.5%, 99.7% unique negatives |
| Same text as the node | The node's template `### Task: … ### Answer: …`, its tokenizer (checked against 3,040 conformance vectors) and its 512-token cut |
| The package is what was registered | The package bytes are committed; its keccak256 matches the registration and the served file |
| The executor is the node's | Scores match a local `adapterexec` bit for bit; identity fields are echoed |
| Purchases are verified | Each paid answer must carry a receipt naming our signer and the signed amount; nothing is retried |

19 tests cover the CVSS arithmetic, the facts parser and the core pipeline: `make test`.

## On Telegraph

| | |
| --- | --- |
| Registration | **335**, Intent `VULNERABILITY_TRIAGE`, registered 30 November 2026 13:02 UTC, [tx `0x2b392cc5…1c4c53`](https://sepolia.etherscan.io/tx/0x2b392cc5c008d6441132c9bb5292f318be25e4ba839f0c87f3d995800c1c4c53) |
| Package | [`packages/v5/VULNERABILITY_TRIAGE.safetensors`](packages/v5/), keccak256 `0xc84bf0b3…4f94525`, 6,308,784 bytes, class hybrid, abi lora-v2 |
| Executor | `https://assay-executor.truly-learning-app.workers.dev/runnable`, Cloudflare Containers |
| Registrant | `0x915B24a4828cE2352Ac65883335FE305B8aCB146` |
| Status | Rejected at the public check: 7 of 15 public pairs ordered correctly, below the 70% floor ([node record](docs/results/registrations.json)) |
| Earlier | 257 (v2) and 260 (v3), both rejected at the public check, 10/15 and 9/15 |

## Limits

- **Transfer.** Held-out accuracy is measured on our own pairs. The public check shows it does not yet transfer to the pool's pairs, so Assay should not be read as an 86% judge of real traffic.
- **Real answers.** The 32 pairs built from bought Miner answers are easy: their wrong answers have no score or answer something else, and picking the longer answer sorts them too. They show the adapter is not broken on real text, not that it judges hard cases.
- **Scope.** Assay judges the score field the intent scores. It does not check exploitability, affected versions or fixes.
- **Speed.** The reference executor scores one text at a time (about 6 seconds each on the container), so a batch of 100 texts takes minutes.

## Run it from source

Python 3.12 with [uv](https://docs.astral.sh/uv/), Go 1.25, and Foundry's `cast` for keccak256.

```bash
make env kit                 # Assay's environment; the official kit at a2f02cd, the MiniCheck release, tools in runs/bin-v2
make test                    # 19 tests
make facts                   # a fresh facts snapshot (the committed one is data/facts/2026-11-26-wide)
make train                   # data/pairs/v5 into runs/v5, about 8 hours on an M-series GPU
make package                 # export, score with the node's engine, print the keccak256
```

The base weights (`lytang/MiniCheck-DeBERTa-v3-Large` at revision `2f2d01a5`) come from the Hugging Face cache; the trainer refuses any other revision.

| Command | What it does |
| --- | --- |
| `python -m assay.domains.vuln_triage.generate --facts <snapshot> --n <pairs> --seed <n> --out data/pairs/<name>` | Builds preference pairs from a facts snapshot |
| `python -m assay.core.evaluate --run runs/<name> --pairs data/pairs/<set>/test.records.jsonl` | Accuracy by fault, question style and answer style |
| `make executor-context PACKAGE=…` then `npx wrangler deploy` in `deploy/executor` | Stages and deploys the executor with the package |
| `make local-executor PACKAGE=…`, then `make preflight PACKAGE=…` | Every check the node makes, without signing anything; `python -m assay.core.register … --send` registers |
| `python -m assay.core.watch --ids <id> --warm <executor>/warm` | Follows a registration to its decision and keeps the executor warm |
| `python -m assay.domains.vuln_triage.collect …`, then `label` | Buys real Miner answers through escrow, capped, and labels them against the record |

Paid and signing commands use keys in the git-ignored `.secrets/` folder.

## Repository

```
src/assay/
  core/                  pairs, text, training, evaluation, executor check, registration, escrow
  domains/vuln_triage/   facts snapshot, CVSS, faults, rendering, generation, real-answer labelling
data/
  facts/                 dated facts snapshots with source hashes
  pairs/                 v1 to v5 preference pairs and their records; real-2026-11-25 from bought answers
  miner-answers/         83 answers bought through Telegraph on 25 November, with receipts
packages/                every registered package (v2, v3 lora-v1; v5 lora-v2) with its manifest
deploy/executor/         the executor image and Worker
docs/results/            the node's records of our registrations
docs/plan.md             the original plan (25 November), before the move to MiniCheck
tests/                   19 tests
```
