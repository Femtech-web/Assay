"""The text the node scores, and its length in the pinned tokenizer's tokens.

The node scores `### Task:\\n<question>\\n\\n### Answer:\\n<answer>` with [CLS] and [SEP] added, at most 512 tokens
(the closing [SEP] is always kept). A pair whose texts run past the limit is cut where the difference may lie, so it
is dropped instead of trained on.
"""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from tokenizers import Tokenizer

ROOT = Path(__file__).resolve().parents[3]
# The MiniCheck 512 release (minicheck-deberta-v3-large-512-v1); ModernBERT lora-v1 was retired on 28 Nov 2026.
TOKENIZER = ROOT / "kit-v2" / "foundation" / "tokenizer.json"
TOKENIZER_SHA256 = "8bfb874b90f3b3ea9481289bf351eef77462f0935f526ea107f53789708cc5d4"
MAX_TOKENS = 512
SPECIAL_TOKENS = 2  # [CLS] and [SEP]


def scored_text(question: str, answer: str) -> str:
    return f"### Task:\n{question}\n\n### Answer:\n{answer}"


@lru_cache(maxsize=1)
def tokenizer() -> Tokenizer:
    return Tokenizer.from_file(str(TOKENIZER))


def token_count(question: str, answer: str) -> int:
    return len(tokenizer().encode(scored_text(question, answer), add_special_tokens=False).ids) + SPECIAL_TOKENS


def fits(question: str, chosen: str, rejected: str, limit: int = MAX_TOKENS) -> bool:
    return max(token_count(question, chosen), token_count(question, rejected)) <= limit
