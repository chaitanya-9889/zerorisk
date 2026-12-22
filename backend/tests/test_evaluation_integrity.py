"""Offline integrity tests for 3-way domain splits, template clustering, Wilson CIs, and holdouts."""

from __future__ import annotations

import json
import re
from pathlib import Path
from urllib.parse import urlsplit

from ml.evaluate import normalize_message_template, wilson_ci
from ml.features import extract_registrable_domain
from ml.predictor import predict_text, predict_url
from ml.train_url import split_url_dataset_3way_by_domain

REPO_ROOT = Path(__file__).resolve().parents[2]
BENIGN_URLS_PATH = REPO_ROOT / "ml" / "eval_benign_urls.json"
INDIA_MESSAGES_PATH = REPO_ROOT / "ml" / "eval_india_messages.json"
UNMASKED_IN_MOBILE_RE = re.compile(r"[6-9]\d{9}")
TWELVE_DIGIT_RE = re.compile(r"\b\d{12}\b")


def test_extract_registrable_domain_multipart_tlds_and_www() -> None:
    """Shared registrable domain helper normalizes case, strips www., and respects PSL."""
    assert extract_registrable_domain("https://onlinecourses.nptel.ac.in/explorer") == "nptel.ac.in"
    assert extract_registrable_domain("https://www.vtop.vit.ac.in/vtop/login") == "vit.ac.in"
    assert extract_registrable_domain("https://echallan.parivahan.gov.in/index") == "parivahan.gov.in"
    assert extract_registrable_domain("https://WWW.OX.AC.UK/admissions") == "ox.ac.uk"
    assert extract_registrable_domain("https://sub.a.example.com/path?x=1") == "example.com"
    assert extract_registrable_domain("www.github.com/login") == "github.com"


def test_three_way_domain_grouped_split_zero_overlap() -> None:
    """70/15/15 GroupShuffleSplit yields zero shared registrable domains across all 3 pairs."""
    urls: list[str] = []
    labels: list[int] = []
    for idx in range(30):
        root = f"campus{idx}.ac.in" if idx % 2 == 0 else f"portal{idx}.com"
        lbl = idx % 2
        for sub in ("www", "login", "docs"):
            urls.append(f"https://{sub}.{root}/page/{idx}")
            labels.append(lbl)

    (
        u_tr,
        u_va,
        u_te,
        y_tr,
        y_va,
        y_te,
        tr_doms,
        va_doms,
        te_doms,
    ) = split_url_dataset_3way_by_domain(urls, labels, random_state=42)
    assert len(u_tr) == len(y_tr) and len(u_va) == len(y_va) and len(u_te) == len(y_te)
    assert len(tr_doms) > 0 and len(va_doms) > 0 and len(te_doms) > 0
    assert len(tr_doms & va_doms) == 0
    assert len(tr_doms & te_doms) == 0
    assert len(va_doms & te_doms) == 0


def test_template_normalization_and_wilson_ci() -> None:
    """Template normalization collapses URLs, emails, and digits; Wilson CI stays bounded."""
    t1 = normalize_message_template("Urgent! Visit https://evil1.xyz/pay Ref 12345 or email a@b.com")
    t2 = normalize_message_template("Urgent! Visit https://evil2.top/login Ref 99887 or email x@y.org")
    assert t1 == t2
    assert "<URL>" in t1 and "<EMAIL>" in t1 and "<NUM>" in t1

    ci_mid = wilson_ci(15, 20)
    assert 0.0 <= ci_mid["low"] <= 0.75 <= ci_mid["high"] <= 1.0
    assert wilson_ci(0, 0) == {"low": 0.0, "high": 0.0}
    assert wilson_ci(10, 10)["high"] == 1.0


def test_eval_benign_urls_json_integrity_and_path_query_coverage() -> None:
    """Benign URL holdout has >= 100 unique URLs, >= 35% with paths/queries, and runs cleanly."""
    data = json.loads(BENIGN_URLS_PATH.read_text(encoding="utf-8"))
    assert isinstance(data, list) and len(data) >= 100

    seen_urls: set[str] = set()
    multi_path_or_query = 0
    low_or_med_count = 0
    for entry in data:
        assert set(entry.keys()) >= {"url", "category"}
        url = str(entry["url"]).strip()
        assert url.startswith(("http://", "https://"))
        assert str(entry["category"]).strip()
        assert url not in seen_urls, f"Duplicate URL in eval_benign_urls.json: {url}"
        seen_urls.add(url)

        parts = urlsplit(url)
        seg_count = len([s for s in parts.path.split("/") if s])
        if seg_count >= 2 or bool(parts.query):
            multi_path_or_query += 1

        pred = predict_url(url)
        assert isinstance(pred["risk_score"], int) and 0 <= pred["risk_score"] <= 100
        assert 3 <= len(pred["top_features"]) <= 5
        if pred["risk_score"] < 70:
            low_or_med_count += 1

    assert (multi_path_or_query / len(data)) >= 0.35
    assert low_or_med_count >= int(len(data) * 0.5)


def test_eval_india_messages_json_integrity_pii_free_and_hinglish() -> None:
    """Indian + Hinglish holdout has >= 240 balanced PII-free messages and runs through predict_text."""
    data = json.loads(INDIA_MESSAGES_PATH.read_text(encoding="utf-8"))
    assert isinstance(data, list) and len(data) >= 240

    benign_count = 0
    scam_count = 0
    seen_texts: set[str] = set()
    benign_correct = 0
    scam_correct = 0

    for entry in data:
        assert set(entry.keys()) >= {"text", "label", "category"}
        text = str(entry["text"]).strip()
        label = entry["label"]
        assert text and str(entry["category"]).strip() and label in (0, 1)
        assert UNMASKED_IN_MOBILE_RE.search(text) is None, f"Unmasked 10-digit mobile found: {text}"
        assert TWELVE_DIGIT_RE.search(text) is None, f"12-digit numeric sequence found: {text}"

        norm = " ".join(text.lower().split())
        assert norm not in seen_texts, f"Duplicate message found: {text}"
        seen_texts.add(norm)

        pred = predict_text(text)
        assert isinstance(pred["risk_score"], int) and 0 <= pred["risk_score"] <= 100
        assert 3 <= len(pred["top_features"]) <= 5

        if label == 0:
            benign_count += 1
            if pred["risk_score"] < 50:
                benign_correct += 1
        else:
            scam_count += 1
            if pred["risk_score"] >= 50:
                scam_correct += 1

    assert benign_count == scam_count
    assert benign_correct >= int(benign_count * 0.6)
    assert scam_correct >= int(scam_count * 0.6)
