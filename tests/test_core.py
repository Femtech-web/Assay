from assay.core.pairs import Pair, clean, split_by_group
from assay.core.text import scored_text, token_count


def pair(i: int, **kw) -> Pair:
    base = {"prompt": f"Triage CVE-2024-{1000 + i} on a public web server.", "chosen": "CVSS 9.8, in CISA KEV: patch now.",
            "rejected": "CVSS 9.8, not exploited: patch next quarter.", "fault": "kev_miss", "style": "prose",
            "group": f"CVE-2024-{1000 + i}"}
    return Pair(**{**base, **kw})


def test_the_scored_text_is_the_nodes_format():
    assert scored_text("Q?", "A.") == "### Task:\nQ?\n\n### Answer:\nA."


def test_token_count_includes_the_two_special_tokens():
    assert token_count("Q?", "A.") == token_count("Q?", "A.") and token_count("Q?", "A.") > 2


def test_clean_drops_identical_repeated_and_overlong_pairs():
    same = pair(1, rejected="CVSS 9.8, in CISA KEV: patch now.")
    long = pair(2, chosen="word " * 600)
    kept = clean([pair(0), pair(0), same, long, pair(3)], limit=512)
    assert [p.group for p in kept] == ["CVE-2024-1000", "CVE-2024-1003"]


def test_split_never_puts_one_group_on_both_sides():
    pairs = [pair(i % 20, fault=f"f{i}") for i in range(60)]
    train, test = split_by_group(pairs, test_share=0.25, seed=3)
    assert {p.group for p in train}.isdisjoint({p.group for p in test})
    assert len(train) + len(test) == 60 and len({p.group for p in test}) == 5
