> **Historical.** This is the plan as written on 25 November 2026, for the ModernBERT `lora-v1` format. Telegraph moved Evaluators to MiniCheck-DeBERTa-v3-Large (`lora-v2`) on 28 November, and v5 was built for it. The [README](../README.md) describes what was built and how it did.

# Build 3: evaluator adapter, plan (25 Nov 2026)

Goal: take the champion seat on an open judgment intent with a margin wide enough to hold it, and keep it.

## 1. Which intent (live data, 25 Nov)

| Intent | Miners scored | Pool (eligible rows / contributors) | Champion | Attempts so far |
|---|---|---|---|---|
| **VULNERABILITY_TRIAGE** | **41** | **848 / 12** | none | zkasuran 55.2% on the hidden round (floor 70%); one executor unreachable |
| DOCUMENT_AUTHENTICITY | 19 | 199 / **3** | none | zkasuran 6 of 15 public pairs today; one executor down |
| EMAIL_SECURITY | 22 | 887 / 10 | none | 9 attempts, best 60.7% |
| VENDOR_VERIFY | 27 | 882 / 8 | none | 6 of 15 public; one 404 |

**Recommendation: VULNERABILITY_TRIAGE.**
- It scores the most Miners on the network (41), so the seat matters most.
- It's our domain. Salence already works with CVSS, CISA KEV, FIRST EPSS and OSV every day.
- Its pool is the largest and most varied (12 contributors), so an adapter that wins there has learned triage, not one author's style. That makes it harder to unseat.
- Salence does not serve it, so the adapter never scores our own Miner.
- DOCUMENT_AUTHENTICITY can't be won yet: the node waits for 5 contributors and its pool has 3. Any adapter there sits at `awaiting_compatible_material`.

The main rival is zkasuran (Season I scorer winner, holds CODE_REVIEW at 96%), who has already tried this intent.

## 2. How the seat is won and kept (from Anjoman's docs)

- **Model:** a plain PEFT LoRA on the pinned ModernBERT-base (`modernbert-base-lora16-v1`).
  - Rank at most 16, targets `Wqkv` `Wo` `Wi`, plus a reward head.
  - Text is `### Task:\n<question>\n\n### Answer:\n<answer>`, at most 512 tokens.
- **Public check:** the node sends 15 pairs to our executor. At least 70% must be ordered correctly, with bit-identical scores. The hidden split never reaches us.
- **Hidden round:** 30 pairs drawn evenly across contributors. The first champion needs 70%. A challenger needs our rate plus 2 points, and at least 70%.
- **Executor:** the kit's reference `adapterexec`, which needs about 4.2 GB of RAM, behind public HTTPS. It has to stay up until the registration leaves pending (up to about 1.5 h).
- **Registration:** `registerWasm` on the Diamond on Sepolia, with a 5 test-USDC bond that's returned on deregister. The package is identified by its keccak256 hash.

Staying champion means winning by a wide margin in the first place, keeping a stronger version ready, and watching for challengers.

## 3. Languages

- **Python 3.12 (uv) for the pipeline:** collecting facts, building pairs, gates, training, evaluation and packaging.
  - The official kit (`float_runtime.train_adapter` and `export_adapter`) is Python, and the tokenizer has to be the pinned one.
  - Stack: pydantic v2, httpx, pytest, ruff.
- **Go, the kit's own tools unmodified at a pinned commit:** `adapterbuild lora` and `adapterexec`. Validators require bit-identical scores, so we never reimplement the runtime.
- **Foundry `cast` for registration:** behind a Makefile target that refuses to run until the hash, the package URL and the executor's identity echo all check out.

## 4. Architecture: an intent-agnostic core with one domain pack per intent

```
<name>/
  Makefile                 one target per stage: facts, pairs, gate, train, eval, package, preflight, register, watch
  pyproject.toml           uv, pinned
  kit/                     telegraph-wasm-baseline at a pinned commit + verified foundation files (sha256)
  src/<pkg>/
    core/                  intent-agnostic
      pairs.py             assemble pairs, fit to 512 tokens with the pinned tokenizer, de-duplicate
      split.py             group splits (by CVE family) so nothing leaks between train and test
      gate.py              the kit's dataset gate + stricter checks of our own (per fault, per style, length parity)
      train.py             wraps the kit trainer; every run writes a record with hashes and settings
      evaluate.py          held-out accuracy by fault, style and length, the length baseline, bootstrap intervals
      package.py           export + adapterbuild + hash and manifest checks
      executor.py          validator-request simulator: 15 pairs, order, latency, identity echo
      register.py          preflight checks, then cast
      watch.py             polls /api/wasm for challengers on our intent
    domains/
      vuln_triage/         the first domain pack
        facts/             NVD (CVSS v3.1/v4 vectors, CWE), CISA KEV, FIRST EPSS, OSV fixed versions; dated snapshots with sha256
        model.py           Vulnerability, Asset, Exposure, TriageAnswer
        questions.py       question styles: one CVE with asset context, rank several CVEs, a scanner finding, "is it exploited"
        answers.py         answer styles: JSON like the Miners return, prose, bullets, a table
        faults.py          the fault library (below), each a pure function with a weight
  tests/
  data/                    fact snapshots (hashed) and generated sets
  docs/results/            every run, its metrics and its package hashes
  deploy/                  executor: Caddy (TLS), systemd unit with memory limit, health check
```

A second domain pack (EMAIL_SECURITY or VENDOR_VERIFY, both close to Triad's work) reuses the whole core if time allows.

## 5. Where the depth goes

1. **Pairs grounded in real records, not made-up ones.** Every pair is built from a real CVE's published facts:
   - its NVD CVSS vector and version;
   - whether CISA KEV lists it, and since when;
   - its EPSS score and percentile on a stated date;
   - its fixed versions from OSV.

   The better answer states those facts. The worse answer is the same answer with one real triage mistake.
2. **A fault library modelled on how triage answers actually go wrong.** Several come from what Salence's head-to-head caught, such as Log4Shell called "Secure" and a made-up advisory treated as critical:
   - **Scores:** a wrong CVSS score; a score that contradicts its severity (9.8 "medium"); a CVSS v2 score labelled v3.1.
   - **Exploitation:** "not exploited" for a KEV-listed CVE; a false KEV claim; EPSS off by an order of magnitude; the EPSS percentile read as a probability; an invented public exploit or ransomware use.
   - **Identity:** a neighbouring CVE's data or product.
   - **Fixes:** a wrong fixed version; "no fix" when one exists.
   - **Priority:** inverted for the asset's exposure; the asset context ignored.
   - **Answer quality:** a contradiction inside the answer; a required field dropped; "cannot determine" when the data exists; "this is safe" certainty.
3. **No shortcuts to learn.** Both answers in a pair use the same style, field order, wording and length band, so they differ only by the fault. Across pairs, styles and lengths vary widely so the model carries over to 12 contributors' writing. Some pairs set a terse correct answer against a long, fluent wrong one, and the reverse.
4. **Real Miner answers as a second source of truth.** We buy answers to our own questions from Miners serving VULNERABILITY_TRIAGE: 0.01 test USDC each, under a hard cap. Each answer is labelled against the records to make realistic pairs, part for training and part as a held-out "real answers" test. That's the closest legitimate stand-in for other contributors' styles, and it uses no pool data.
5. **Measurement before registration.** Register only when all of these hold:
   - held-out accuracy (split by CVE family) is at least 85%;
   - the real-answers set is at least 80%;
   - no fault class is below 70%;
   - it beats the length baseline by more than 25 points.

   Every run records its data hashes, settings and results in `docs/results/`.
6. **Reproducible.** The kit commit, foundation and tokenizer hashes, seeds and snapshot hashes are all pinned, so `make reproduce` rebuilds the exact package. Before registering, the executor is checked locally against the kit's own scoring, bit for bit.
7. **Integrity, written down and enforced:**
   - nothing is inferred or scraped from the pool;
   - nothing is trained on network data;
   - the executor never logs request bodies, only counts, sizes and timings;
   - we don't contribute pool material to an intent we compete on;
   - Salence is never registered for VULNERABILITY_TRIAGE.

## 6. Timeline (deadline 1 Dec, 23:59 UTC)

| Day | Work |
|---|---|
| 26 Nov | Repo, kit pinned, foundation verified. Facts snapshot (KEV catalogue, EPSS, NVD for about 2,000 CVEs). Model, styles, first 10 faults. Dataset gate passing. A 500-pair pilot through the whole chain: train, export, adapterbuild, local adapterexec bit-identical. |
| 27 Nov | Full fault library. Real Miner answers bought under a cap. v1 trained on 3,000-5,000 pairs. Evaluation report. Executor live and checked with the validator simulator. |
| 28 Nov | Register v1 and follow it to a decision. Train v2 if v1 misses, or to widen the margin. |
| 29-30 Nov | README, results, the challenger watch, the video segment, an X post with a flier. |

Frontier runs (26 to 28 Nov) and the demo video (30 Nov) run alongside; training is mostly unattended.

## 7. Decisions needed

1. **Intent:** VULNERABILITY_TRIAGE (recommended) or DOCUMENT_AUTHENTICITY.
2. **Executor hosting:** a small VPS with at least 8 GB of RAM (most reliable; about €5-10 a month), or this Mac behind a tunnel during each evaluation window (free, but the Mac must stay on and connected).
3. **Name** for the build.

Training runs on this Mac (M1 Pro, 16 GB) by default, overnight on CPU if needed. A free GPU notebook (Kaggle or Colab) is the faster fallback.
