"""Train the baseline XGBoost URL phishing classifier from raw URL strings."""

from __future__ import annotations

import csv
import random
import re
from pathlib import Path

import joblib
import numpy as np
from sklearn.metrics import classification_report, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from xgboost import XGBClassifier

from ml.features import URL_FEATURE_NAMES, extract_url_features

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

        if rng.random() < 0.40:
            candidate = candidate.rstrip("/") + rng.choice(BENIGN_TRAINING_PATHS)
        adjusted.append(candidate)
    return adjusted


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


def train_url_model() -> None:
    """Extract raw-URL lexical features, train XGBClassifier, evaluate, and persist joblib."""
    urls, labels = load_balanced_url_dataset()
    print(f"Loaded balanced URL sample: {len(urls)} rows (phishing={sum(labels)}, legit={len(labels) - sum(labels)})")

    u_train, u_test, y_train_list, y_test_list = train_test_split(
        urls,
        labels,
        test_size=0.2,
        random_state=RANDOM_STATE,
        stratify=labels,
    )
    train_urls = _debias_legit_training_urls(u_train, y_train_list)

    X_train = np.asarray([extract_url_features(u) for u in train_urls], dtype=np.float32)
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

    y_pred = model.predict(X_test)
    precision = precision_score(y_test, y_pred)
    recall = recall_score(y_test, y_pred)
    f1 = f1_score(y_test, y_pred)

    print(f"URL Test Split ({len(y_test)} rows) — Precision: {precision:.4f}, Recall: {recall:.4f}, F1: {f1:.4f}")
    print(classification_report(y_test, y_pred, target_names=["Legitimate (0)", "Phishing (1)"], digits=4))

    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    artifact = {
        "model": model,
        "feature_names": list(URL_FEATURE_NAMES),
    }
    joblib.dump(artifact, MODEL_PATH, compress=3)
    size_kb = MODEL_PATH.stat().st_size / 1024
    print(f"Saved URL model to {MODEL_PATH} ({size_kb:.1f} KB)")


if __name__ == "__main__":
    train_url_model()
