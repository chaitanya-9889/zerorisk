"""Train the baseline XGBoost URL phishing classifier from raw URL strings."""

from __future__ import annotations

import csv
import random
import re
from pathlib import Path

import joblib
import numpy as np
from sklearn.metrics import classification_report, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import GroupShuffleSplit
from xgboost import XGBClassifier

from ml.features import URL_FEATURE_NAMES, extract_registrable_domain, extract_url_features

REPO_ROOT = Path(__file__).resolve().parents[1]
DATA_PATH = REPO_ROOT / "ml" / "data" / "PhiUSIIL_Phishing_URL_Dataset.csv"
MODEL_PATH = REPO_ROOT / "ml" / "models" / "url_model.joblib"

SAMPLE_PER_CLASS = 20_000
RANDOM_STATE = 42
BENIGN_TRAINING_PATHS: tuple[str, ...] = (
    "/about",
    "/docs",
    "/docs/overview",
    "/help",
    "/contact",
    "/courses",
    "/e-learning",
    "/vtop/login",
    "/products/overview",
    "/support/faq",
    "/en/latest/guide/reference.html",
    "/2026/04/release-notes",
)
BENIGN_HYPHENATED_PATHS: tuple[str, ...] = (
    "/personal-banking/online-banking",
    "/how-it-works",
    "/business-solutions/payment-gateway/",
    "/en/about-us/services.html",
    "/docs/getting-started/overview",
    "/courses/e-learning",
    "/personal-banking/internet-banking",
    "/selfcare/plans/prepaid-plans/",
    "/help-center/account-settings",
    "/en-in/home/tracking.html",
)
BENIGN_QUERY_STRINGS: tuple[str, ...] = (
    "?tab=summary&lang=en",
    "?ref=nav&page=2",
    "?utm_source=portal",
    "?page=2&sort=latest",
    "?lang=en&ref=home",
    "?category=all&view=list",
    "?loc=en_IN",
    "?q=documentation&page=1",
)
BENIGN_SUBDOMAIN_PREFIXES: tuple[str, ...] = (
    "portal.",
    "docs.",
    "onlinecourses.",
    "vtop.",
)
BENIGN_MULTIPART_TLDS: tuple[str, ...] = (
    ".ac.in",
    ".gov.in",
    ".co.uk",
    ".edu",
)
_SWAP_SINGLE_TLD_RE = re.compile(r"^(https?://[^/?#]+?)\.(?:com|org|net)(?=$|[/?#])", re.IGNORECASE)


def _debias_legit_training_urls(urls: list[str], labels: list[int], seed: int = RANDOM_STATE) -> list[str]:
    """Counteract PhiUSIIL 'https://www.<root>.com' bias with realistic paths, subdomains, and multi-TLDs."""
    rng = random.Random(seed)
    adjusted: list[str] = []
    for url, label in zip(urls, labels):
        if label != 0:
            adjusted.append(url)
            continue
        candidate = url
        # Strip 'www.' on 45% of samples or replace with a clean benign single subdomain on 18%.
        sub_roll = rng.random()
        if candidate.startswith("https://www."):
            if sub_roll < 0.45:
                candidate = "https://" + candidate[len("https://www.") :]
            elif sub_roll < 0.63:
                candidate = "https://" + rng.choice(BENIGN_SUBDOMAIN_PREFIXES) + candidate[len("https://www.") :]
        elif candidate.startswith("https://") and sub_roll < 0.12:
            candidate = "https://" + rng.choice(BENIGN_SUBDOMAIN_PREFIXES) + candidate[len("https://") :]

        # Teach the model that multi-part country/academic suffixes are normal benign infrastructure.
        if rng.random() < 0.15 and _SWAP_SINGLE_TLD_RE.match(candidate):
            candidate = _SWAP_SINGLE_TLD_RE.sub(rf"\1{rng.choice(BENIGN_MULTIPART_TLDS)}", candidate, count=1)

        path_roll = rng.random()
        if path_roll < 0.30:
            candidate = candidate.rstrip("/") + rng.choice(BENIGN_HYPHENATED_PATHS)
        elif path_roll < 0.52:
            candidate = candidate.rstrip("/") + rng.choice(BENIGN_TRAINING_PATHS)

        if rng.random() < 0.25:
            candidate = candidate + rng.choice(BENIGN_QUERY_STRINGS)
        adjusted.append(candidate)
    return adjusted


def split_url_dataset_3way_by_domain(
    urls: list[str],
    labels: list[int],
    *,
    random_state: int = RANDOM_STATE,
) -> tuple[
    list[str],
    list[str],
    list[str],
    list[int],
    list[int],
    list[int],
    set[str],
    set[str],
    set[str],
]:
    """Split URLs 70/15/15 with GroupShuffleSplit on registrable root domain (zero overlap across all 3 pairs)."""
    if len(urls) != len(labels):
        raise ValueError("urls and labels must have equal length.")
    groups = [extract_registrable_domain(u) or u.strip().lower() for u in urls]
    gss_outer = GroupShuffleSplit(n_splits=1, test_size=0.30, random_state=random_state)
    train_idx, temp_idx = next(gss_outer.split(urls, labels, groups=groups))

    temp_urls = [urls[i] for i in temp_idx]
    temp_labels = [labels[i] for i in temp_idx]
    temp_groups = [groups[i] for i in temp_idx]
    gss_inner = GroupShuffleSplit(n_splits=1, test_size=0.50, random_state=random_state + 1)
    val_rel, test_rel = next(gss_inner.split(temp_urls, temp_labels, groups=temp_groups))

    u_train = [urls[i] for i in train_idx]
    y_train = [labels[i] for i in train_idx]
    u_val = [temp_urls[i] for i in val_rel]
    y_val = [temp_labels[i] for i in val_rel]
    u_test = [temp_urls[i] for i in test_rel]
    y_test = [temp_labels[i] for i in test_rel]

    train_domains = {groups[i] for i in train_idx}
    val_domains = {temp_groups[i] for i in val_rel}
    test_domains = {temp_groups[i] for i in test_rel}

    assert len(train_domains & val_domains) == 0, "Domain leakage between train and val"
    assert len(train_domains & test_domains) == 0, "Domain leakage between train and test"
    assert len(val_domains & test_domains) == 0, "Domain leakage between val and test"
    return u_train, u_val, u_test, y_train, y_val, y_test, train_domains, val_domains, test_domains


def sweep_optimal_threshold(
    y_true: list[int],
    scores_0_100: list[float],
    *,
    max_fpr: float = 0.05,
) -> tuple[int, dict[str, object]]:
    """Sweep thresholds 25..75 (step 5) on validation only; maximize F1 subject to FPR <= max_fpr."""
    yt = np.asarray(y_true, dtype=np.int32)
    sc = np.asarray(scores_0_100, dtype=np.float64)
    best_under_cap: tuple[float, int, dict[str, object]] | None = None
    fallback_best: tuple[float, float, int, dict[str, object]] | None = None

    sweep_rows: list[dict[str, object]] = []
    for thr in range(25, 80, 5):
        yp = (sc >= thr).astype(np.int32)
        tn, fp, fn, tp = (int(v) for v in confusion_matrix(yt, yp, labels=[0, 1]).ravel())
        fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
        prec = float(precision_score(yt, yp, zero_division=0))
        rec = float(recall_score(yt, yp, zero_division=0))
        f1 = float(f1_score(yt, yp, zero_division=0))
        row: dict[str, object] = {
            "threshold": thr,
            "precision": round(prec, 4),
            "recall": round(rec, 4),
            "f1": round(f1, 4),
            "fpr": round(fpr, 4),
        }
        sweep_rows.append(row)
        if fpr <= max_fpr:
            if best_under_cap is None or f1 > best_under_cap[0]:
                best_under_cap = (f1, thr, row)
        if fallback_best is None or (fpr < fallback_best[0]) or (fpr == fallback_best[0] and f1 > fallback_best[1]):
            fallback_best = (fpr, f1, thr, row)

    if best_under_cap is not None:
        _, chosen_thr, chosen_row = best_under_cap
        return chosen_thr, {"fpr_cap_met": True, "max_fpr": max_fpr, "chosen": chosen_row, "sweep": sweep_rows}

    assert fallback_best is not None
    _, _, chosen_thr, chosen_row = fallback_best
    return chosen_thr, {"fpr_cap_met": False, "max_fpr": max_fpr, "chosen": chosen_row, "sweep": sweep_rows}


def load_balanced_url_dataset(
    csv_path: Path = DATA_PATH,
    per_class: int = SAMPLE_PER_CLASS,
    seed: int = RANDOM_STATE,
) -> tuple[list[str], list[int]]:
    """Load unique raw URLs from PhiUSIIL and invert labels (1=phishing, 0=legit)."""
    phishing_urls: list[str] = []
    legit_urls: list[str] = []
    seen: set[str] = set()

    with csv_path.open("r", encoding="utf-8-sig", errors="replace", newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            raw_url = (row.get("URL") or "").strip()
            raw_label = (row.get("label") or "").strip()
            if not raw_url or raw_label not in {"0", "1"} or raw_url in seen:
                continue
            seen.add(raw_url)
            # PhiUSIIL encodes 0=phishing and 1=legitimate; invert to 1=phishing, 0=legitimate.
            if raw_label == "0":
                phishing_urls.append(raw_url)
            else:
                legit_urls.append(raw_url)

    rng = random.Random(seed)
    rng.shuffle(phishing_urls)
    rng.shuffle(legit_urls)

    n = min(per_class, len(phishing_urls), len(legit_urls))
    sampled_pairs = [(u, 1) for u in phishing_urls[:n]] + [(u, 0) for u in legit_urls[:n]]
    rng.shuffle(sampled_pairs)

    urls = [u for u, _ in sampled_pairs]
    labels = [y for _, y in sampled_pairs]
    return urls, labels


def split_url_dataset_by_domain(
    urls: list[str],
    labels: list[int],
    *,
    test_size: float = 0.2,
    random_state: int = RANDOM_STATE,
) -> tuple[list[str], list[str], list[int], list[int], set[str], set[str]]:
    """Split URLs with GroupShuffleSplit on registrable root domain so zero domains overlap."""
    if len(urls) != len(labels):
        raise ValueError("urls and labels must have equal length.")
    groups = [extract_registrable_domain(u) or u.strip().lower() for u in urls]
    splitter = GroupShuffleSplit(n_splits=1, test_size=test_size, random_state=random_state)
    train_idx, test_idx = next(splitter.split(urls, labels, groups=groups))

    u_train = [urls[i] for i in train_idx]
    u_test = [urls[i] for i in test_idx]
    y_train = [labels[i] for i in train_idx]
    y_test = [labels[i] for i in test_idx]

    train_domains = {groups[i] for i in train_idx}
    test_domains = {groups[i] for i in test_idx}
    overlap = train_domains & test_domains
    assert len(overlap) == 0, f"Domain leakage detected across split: {len(overlap)} shared domain(s)"
    return u_train, u_test, y_train, y_test, train_domains, test_domains


def train_url_model() -> None:
    """Extract raw-URL lexical features, train XGBClassifier on 3-way split, freeze val threshold, save joblib."""
    urls, labels = load_balanced_url_dataset()
    print(f"Loaded balanced URL sample: {len(urls)} rows (phishing={sum(labels)}, legit={len(labels) - sum(labels)})")

    (
        u_train,
        u_val,
        u_test,
        y_train_list,
        y_val_list,
        y_test_list,
        train_domains,
        val_domains,
        test_domains,
    ) = split_url_dataset_3way_by_domain(urls, labels, random_state=RANDOM_STATE)
    print(
        f"3-way domain-grouped split: train={len(u_train)} ({len(train_domains)}d), "
        f"val={len(u_val)} ({len(val_domains)}d), test={len(u_test)} ({len(test_domains)}d), "
        f"overlaps=(tv={len(train_domains & val_domains)}, tt={len(train_domains & test_domains)}, vt={len(val_domains & test_domains)})"
    )
    train_urls = _debias_legit_training_urls(u_train, y_train_list, seed=RANDOM_STATE)
    val_urls = _debias_legit_training_urls(u_val, y_val_list, seed=RANDOM_STATE + 100)

    X_train = np.asarray([extract_url_features(u) for u in train_urls], dtype=np.float32)
    X_val = np.asarray([extract_url_features(u) for u in val_urls], dtype=np.float32)
    X_test = np.asarray([extract_url_features(u) for u in u_test], dtype=np.float32)
    y_train = np.asarray(y_train_list, dtype=np.int32)
    y_test = np.asarray(y_test_list, dtype=np.int32)

    model = XGBClassifier(
        n_estimators=150,
        max_depth=4,
        learning_rate=0.1,
        subsample=0.9,
        colsample_bytree=0.9,
        eval_metric="logloss",
        random_state=RANDOM_STATE,
        n_jobs=4,
    )
    model.fit(X_train, y_train)

    val_scores = (model.predict_proba(X_val)[:, 1] * 100.0).tolist()
    val_opt_thr, sweep_info = sweep_optimal_threshold(y_val_list, val_scores, max_fpr=0.05)
    print(f"Validation-frozen threshold (FPR<=0.05): {val_opt_thr} ({sweep_info['chosen']})")

    test_scores = model.predict_proba(X_test)[:, 1] * 100.0
    for thr_label, thr in (("50", 50), (f"val_opt={val_opt_thr}", val_opt_thr)):
        y_pred = (test_scores >= thr).astype(np.int32)
        precision = precision_score(y_test, y_pred)
        recall = recall_score(y_test, y_pred)
        f1 = f1_score(y_test, y_pred)
        print(
            f"URL Test Split ({len(y_test)} rows, thr={thr_label}) — "
            f"Precision: {precision:.4f}, Recall: {recall:.4f}, F1: {f1:.4f}"
        )
    print(
        classification_report(
            y_test,
            (test_scores >= 50).astype(np.int32),
            target_names=["Legitimate (0)", "Phishing (1)"],
            digits=4,
        )
    )

    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    artifact = {
        "model": model,
        "feature_names": list(URL_FEATURE_NAMES),
        "val_optimal_threshold": int(val_opt_thr),
    }
    joblib.dump(artifact, MODEL_PATH, compress=3)
    size_kb = MODEL_PATH.stat().st_size / 1024
    print(f"Saved URL model to {MODEL_PATH} ({size_kb:.1f} KB)")


if __name__ == "__main__":
    train_url_model()
