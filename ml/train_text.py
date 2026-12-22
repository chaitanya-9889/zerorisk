"""Train the TF-IDF + domain-signal Logistic Regression SMS & email scam classifier."""

from __future__ import annotations

import csv
import random
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import joblib  # noqa: E402
from sklearn.feature_extraction.text import TfidfVectorizer  # noqa: E402
from sklearn.linear_model import LogisticRegression  # noqa: E402
from sklearn.metrics import classification_report, f1_score, precision_score, recall_score  # noqa: E402
from sklearn.model_selection import train_test_split  # noqa: E402
from sklearn.pipeline import FeatureUnion, Pipeline  # noqa: E402

from ml.text_features import TextSignalTransformer  # noqa: E402

SMS_PATH = REPO_ROOT / "ml" / "data" / "india_spam_sms.csv"
EMAIL_PATH = REPO_ROOT / "ml" / "data" / "phishing_legit_dataset_KD_10000.csv"
MODEL_PATH = REPO_ROOT / "ml" / "models" / "text_model.joblib"

RANDOM_STATE = 42
PAIRED_SAMPLE_WEIGHT = 15.0


def build_paired_indian_samples() -> tuple[list[str], list[int]]:
    """Generate deterministic synthetic paired Safe (0) and Scam (1) Indian SMS variations."""
    safe_samples: list[str] = []
    scam_samples: list[str] = []

    # 1. Bank UPI Debit & Credit Alerts (Synthetic placeholders only — zero real PII)
    banks = [
        ("SBI", "1800111109", "18001234", "sbi-kyc-verify.tk"),
        ("HDFC Bank", "18002026161", "18001600", "hdfc-kyc-update.xyz"),
        ("ICICI Bank", "18001080", "18002662", "icici-upi-verify.top"),
        ("Axis Bank", "18001035577", "18004195959", "axis-pan-alert.site"),
        ("Kotak Bank", "18002740110", "18002660811", "kotak-kyc-help.online"),
    ]
    accounts = ["X1234", "XXXXXX1234", "XX4321", "X5678", "XXXX9012"]
    names = ["RAHUL VERMA", "ANITA SHARMA", "AMIT PATEL", "PRIYA NAIR", "ROHAN JOSHI"]
    amounts = ["183.00", "100.00", "450.00", "1250.50", "89.00"]
    dates = ["24Nov26", "03-12-26", "11-12-26", "05Dec26", "19-11-26"]
    refs = ["122017870921", "074820197408", "432198765432", "998877665544", "556677889900"]

    for idx, (bank, toll1, toll2, fake_domain) in enumerate(banks):
        acc = accounts[idx]
        person = names[idx]
        amt = amounts[idx]
        dt = dates[idx]
        ref = refs[idx]

        safe_samples.extend(
            [
                f"Dear UPI user A/C {acc} debited by {amt} on date {dt} trf to {person} Refno {ref} If not u? call-{toll1} for other services-{toll2}-{bank}",
                f"Dear UPI User, your A/c {acc}-credited by Rs.{amt} on {dt} transfer from {person} Ref No {ref} -{bank}",
                f"Alert: Your A/C {acc} is debited for Rs.{amt} on {dt} towards UPI/{person} UTR {ref}. If not done by you, call {toll1}. Never share OTP/PIN -{bank}",
                f"Update: A/c {acc} credited with INR {amt} on {dt} via UPI from {person}. Ref No {ref}. For help call {toll1} -{bank}",
                f"Your {bank} debit card ending 4321 was used for Rs.{amt} on {dt}. Avl Bal Rs.15240.00. If not u call {toll1}. Do not share OTP.",
            ]
        )

        scam_samples.extend(
            [
                f"Dear UPI user A/C {acc} debited Rs.{amt} unexpectedly. Verify immediately or account will be blocked: http://{fake_domain}/unblock -{bank}",
                f"URGENT: Your {bank} A/c {acc} KYC has expired today. Update PAN & UPI PIN now at https://{fake_domain}/kyc or account suspended.",
                f"Dear {bank} customer, suspicious transfer Rs.{amt} on A/C {acc} Refno {ref}. Enter OTP and UPI PIN here to cancel: http://{fake_domain}/cancel",
                f"{bank} Alert: Your UPI ID on A/c {acc} is deactivated. Click https://{fake_domain}/verify and submit MPIN within 2 hours.",
                f"Dear Customer, your {bank} account {acc} is on hold due to pending KYC update. Download {bank.replace(' ', '_')}_KYC.apk or visit http://{fake_domain}",
            ]
        )

    # 2. Telecom & Payment App Recharge Offers (Jio / Airtel / Vi / PhonePe / GPay)
    telco_variants = [
        ("Jio", "98XXXXXX01", "Rs.3599", "JioTV, JioHotstar+ Hollywood", "2.5GB/day", "365 days", "PhonePe", "Rs.400", "https://phon.pe/jioj", "jio-free-offer.tk"),
        ("Jio", "98XXXXXX02", "Rs.899", "JioCinema & JioTV", "2GB/day", "90 days", "PhonePe", "Rs.150", "https://phon.pe/jioplan", "jio-bonus-claim.xyz"),
        ("Airtel", "99XXXXXX03", "Rs.979", "Airtel Xstream Play", "2GB/day", "84 days", "Google Pay", "Rs.100", "https://airtel.in/recharge", "airtel-5g-free.top"),
        ("Vi", "97XXXXXX04", "Rs.859", "Vi Movies & TV", "1.5GB/day", "84 days", "PhonePe", "Rs.120", "https://myvi.in/offers", "vi-free-recharge.site"),
        ("Jio", "96XXXXXX05", "Rs.2999", "JioTV & cloud storage", "2.5GB/day", "365 days", "PhonePe", "Rs.300", "https://jio.com/plans", "jio-anniversary-win.xyz"),
    ]

    for telco, phone, price, perks, data, days, payapp, reward, official_url, fake_domain in telco_variants:
        safe_samples.extend(
            [
                f"Recharge your {telco} no. {phone} with {price} Plan & Enjoy {telco}'s Mega Anniversary offer - Extra Data (10GB x 12) + 1000 Live TV channels via {perks} & more, Unlimited 5G + {data} + Unlimited Calls for {days}. Use {payapp} app & get upto {reward} Rewards. T&CA. {official_url}",
                f"Special {telco} plan for {phone}: Recharge {price} for {data} + Unlimited Calls for {days} with {perks}. Pay via {payapp} app. T&CA. {official_url}",
                f"Reminder: Your {telco} {phone} pack is ready for renewal. Recharge {price} in the official {telco} or {payapp} app for {days} validity and upto {reward} Rewards. T&CA.",
            ]
        )

        scam_samples.extend(
            [
                f"Congratulations! {telco} Anniversary Free Recharge {price} approved for {phone}. Claim free 365 days data now: http://{fake_domain}/claim",
                f"Your {telco} SIM {phone} will be deactivated in 2 hours due to KYC pending. Verify OTP & pay Rs.10 fee at https://{fake_domain}/verify",
                f"You won {reward} {payapp} cashback on {telco} recharge! Enter your UPI PIN at https://{fake_domain}/cashback or install {telco}_Reward.apk",
            ]
        )

    # 3. Courier & IndiaPost Delivery Updates
    courier_variants = [
        ("IndiaPost", "SP_INLAND_PARCEL", "EU000000000IN", "12-11-2026 17:56:24", "indiapost-address.xyz"),
        ("IndiaPost", "SP_INLAND_PARCEL", "EU112233445IN", "04-12-2026 14:12:10", "indiapost-redelivery.top"),
        ("BlueDart", "AWB", "BD000012345IN", "10-12-2026 11:30:00", "bluedart-track-pay.site"),
        ("DTDC", "Consignment", "DT000067890IN", "09-12-2026 16:05:45", "dtdc-parcel-fee.tk"),
        ("Delhivery", "Shipment", "DL000054321IN", "11-12-2026 09:42:18", "delhivery-update-kyc.xyz"),
    ]

    for carrier, tag, tracking, dt, fake_domain in courier_variants:
        safe_samples.extend(
            [
                f"Delivery attempt for {tag} No: {tracking} is Successful on {dt} - {carrier}",
                f"Your {carrier} {tag} No: {tracking} has been dispatched on {dt} and is out for delivery today.",
                f"Update: {tag} No {tracking} delivered successfully on {dt}. Thank you for using {carrier}.",
            ]
        )

        scam_samples.extend(
            [
                f"{carrier}: Your parcel {tracking} is held at warehouse due to incomplete address. Update address & pay Rs.25 redelivery fee at http://{fake_domain}",
                f"URGENT {carrier} Notice: Delivery attempt failed for {tracking}. Confirm address within 12 hours or parcel returned: https://{fake_domain}/track",
                f"{carrier} Alert: Parcel {tracking} suspended at customs. Install {carrier}_Track.apk or share OTP at https://{fake_domain}/fee",
            ]
        )

    # 4. Bank App Informational Nudges (SBI Yono / Mobile Banking)
    app_variants = [
        ("SBI", "Yono", "yono-sbi-kyc.tk"),
        ("SBI", "Yono", "sbi-yono-unblock.xyz"),
        ("HDFC Bank", "HDFC MobileBanking", "hdfc-app-verify.top"),
        ("ICICI Bank", "iMobile Pay", "icici-imobile-kyc.site"),
        ("Axis Bank", "Axis Mobile", "axis-mobile-update.online"),
    ]

    for bank, app_name, fake_domain in app_variants:
        safe_samples.extend(
            [
                f"Dear Customer, Switch to cashless freedom on {app_name} with UPI. Register now! Log in to {app_name}> Activate UPI ID -{bank}",
                f"Dear Customer, enjoy instant bill payments and scan & pay on {app_name}. Log in to {app_name}> Payments> UPI -{bank}",
                f"Manage your debit card limits safely anytime. Open the official {app_name} app> Cards> Manage Limits. Never share OTP -{bank}",
            ]
        )

        scam_samples.extend(
            [
                f"Dear Customer, your {app_name} account is deactivated! Verify your login and PAN immediately at http://{fake_domain}/login -{bank}",
                f"URGENT: Your {bank} {app_name} access will be blocked within 24 hours. Click https://{fake_domain}/activate and enter MPIN & OTP.",
                f"Security Alert: {app_name} KYC expired. Update credentials via https://{fake_domain}/yono or download {app_name.replace(' ', '_')}_Update.apk",
            ]
        )

    # 5. Official vs Fake Indian Traffic E-Challan SMS
    echallan_variants = [
        ("ECHALLN-MH", "MH12AB1234", "MH2600123456", "10-12-2026", "echallan-pay.xyz", "+919800001122"),
        ("ECHALLN-DL", "DL01CD5678", "DL2600987654", "08-12-2026", "parivahan-fine.top", "+919700003344"),
        ("ECHALLN-KA", "KA03EF9012", "KA2600456789", "06-12-2026", "rto-challan-pay.tk", "+919600005566"),
        ("ECHALLN-UP", "UP16GH3456", "UP2600223344", "05-12-2026", "traffic-echallan-up.site", "+919500007788"),
        ("ECHALLN-TN", "TN09IJ7890", "TN2600667788", "04-12-2026", "parivahan-court-pay.online", "+919400009900"),
    ]

    for sender_id, vehicle, challan_no, dt, fake_domain, mobile_num in echallan_variants:
        safe_samples.extend(
            [
                f"{sender_id}: E-Challan No {challan_no} issued for vehicle {vehicle} on {dt} for traffic violation. Check details or pay on official portal echallan.parivahan.gov.in",
                f"{sender_id}: Notice for Challan {challan_no}, Vehicle {vehicle}, Date {dt}. Visit official portal https://echallan.parivahan.gov.in to view violation.",
                f"Traffic E-Challan {challan_no} recorded for {vehicle} on {dt} ({sender_id}). No OTP or app download required; verify only at echallan.parivahan.gov.in.",
            ]
        )

        scam_samples.extend(
            [
                f"URGENT Traffic Notice from {mobile_num}: Challan {challan_no} for {vehicle} unpaid. Pay online immediately within 2 hours or license suspension: http://{fake_domain}/pay",
                f"Court warrant issued for vehicle {vehicle} e-challan {challan_no}! Download RTO_Challan.apk or contact on WhatsApp {mobile_num} immediately.",
                f"RTO E-Challan {challan_no} pending for {vehicle}. Click https://{fake_domain}/challan and enter UPI PIN / OTP to avoid legal action and license cancellation.",
                f"Traffic Challan notice received on WhatsApp: Install eChallan_Pay.apk from https://{fake_domain}/app to clear fine for {vehicle} today.",
            ]
        )

    # 6. Synthetic Periodic Re-KYC Reminders vs Hinglish Scam Counterparts (distinct from eval set)
    rekyc_and_hinglish_pairs = [
        (
            "Reminder: Periodic Re-KYC update for account ending 3104 is due this quarter. Please visit your home branch or log in via the official banking app. No external link or OTP is required.",
            "Aapka khata block ho jayega aaj! Turant is link par click karein aur apna OTP bataye: http://bank-rekyc-now.tk/verify",
        ),
        (
            "Annual KYC update is due for your savings profile. Update documents safely at the nearest branch or inside official mobile banking. We never ask for OTP or PIN.",
            "Bijli connection kat jayega raat 9 baje! Turant bill pay karne ke liye link par click karein: http://bijli-bill-pay.xyz",
        ),
        (
            "Suraksha soochna: Kisi ko bhi apna OTP ya UPI PIN na bataye. Bank kabhi call karke PIN nahi maangta.",
            "Cashback pane ke liye turant apna UPI PIN dalein aur link par click karein: http://upi-prize-win.top",
        ),
        (
            "Routine Re-KYC reminder: Complete document verification in our official app or nearest branch within 30 days. Ignore any unofficial messages.",
            "Aapka SIM band ho jayega 2 ghante mein! Turant KYC ke liye OTP share karein: http://sim-kyc-fast.site",
        ),
        (
            "Aapka parcel order confirm ho gaya hai. Tracking details official courier app mein dekhein. Kisi unknown link par pay na karein.",
            "Aapka bank khata band ho jayega turant! Verify karne ke liye UPI PIN dalein ya APK download karein: http://khata-fix.cfd",
        ),
    ]
    for safe_msg, scam_msg in rekyc_and_hinglish_pairs:
        safe_samples.append(safe_msg)
        scam_samples.append(scam_msg)

    safe_unique = list(dict.fromkeys(safe_samples))
    scam_unique = list(dict.fromkeys(scam_samples))
    texts = safe_unique + scam_unique
    labels = [0] * len(safe_unique) + [1] * len(scam_unique)
    return texts, labels


def load_combined_text_dataset(
    sms_path: Path = SMS_PATH,
    email_path: Path = EMAIL_PATH,
    seed: int = RANDOM_STATE,
) -> tuple[list[str], list[int]]:
    """Combine SMS and email CSV datasets into deduplicated (text, binary_label) pairs."""
    pairs: list[tuple[str, int]] = []
    seen_texts: set[str] = set()

    for path in (sms_path, email_path):
        with path.open("r", encoding="utf-8-sig", errors="replace", newline="") as f:
            reader = csv.DictReader(f)
            for row in reader:
                text = (row.get("text") or "").strip()
                raw_label = (row.get("label") or "").strip()
                if not text or raw_label not in {"0", "1"}:
                    continue
                if text in seen_texts:
                    continue
                seen_texts.add(text)
                pairs.append((text, int(raw_label)))

    random.Random(seed).shuffle(pairs)
    return [t for t, _ in pairs], [y for _, y in pairs]


def train_text_model() -> None:
    """Train combined TF-IDF + domain-signal LogisticRegression pipeline and save joblib."""
    base_texts, base_labels = load_combined_text_dataset()
    paired_texts, paired_labels = build_paired_indian_samples()

    base_x_tr, base_x_te, base_y_tr, base_y_te = train_test_split(
        base_texts,
        base_labels,
        test_size=0.2,
        random_state=RANDOM_STATE,
        stratify=base_labels,
    )
    pair_x_tr, pair_x_te, pair_y_tr, pair_y_te = train_test_split(
        paired_texts,
        paired_labels,
        test_size=0.2,
        random_state=RANDOM_STATE,
        stratify=paired_labels,
    )

    X_train = base_x_tr + pair_x_tr
    y_train = base_y_tr + pair_y_tr
    sample_weights = [1.0] * len(base_x_tr) + [PAIRED_SAMPLE_WEIGHT] * len(pair_x_tr)

    X_test = base_x_te + pair_x_te
    y_test = base_y_te + pair_y_te

    print(
        f"Base corpus: {len(base_texts)} unique rows | "
        f"Paired Indian set: {len(paired_texts)} rows "
        f"(train weight={PAIRED_SAMPLE_WEIGHT}x)"
    )

    pipeline = Pipeline(
        [
            (
                "features",
                FeatureUnion(
                    [
                        (
                            "tfidf",
                            TfidfVectorizer(
                                max_features=5000,
                                ngram_range=(1, 2),
                                lowercase=True,
                                strip_accents="unicode",
                                sublinear_tf=True,
                            ),
                        ),
                        ("signals", TextSignalTransformer()),
                    ]
                ),
            ),
            (
                "clf",
                LogisticRegression(
                    max_iter=1500,
                    class_weight="balanced",
                    random_state=RANDOM_STATE,
                ),
            ),
        ]
    )
    pipeline.fit(X_train, y_train, clf__sample_weight=sample_weights)

    y_pred = pipeline.predict(X_test)
    precision = precision_score(y_test, y_pred)
    recall = recall_score(y_test, y_pred)
    f1 = f1_score(y_test, y_pred)

    pair_pred = pipeline.predict(pair_x_te)
    pair_f1 = f1_score(pair_y_te, pair_pred)

    print(
        f"Combined Test Split ({len(y_test)} rows) — "
        f"Precision: {precision:.4f}, Recall: {recall:.4f}, F1: {f1:.4f} | "
        f"Paired Indian Holdout F1 ({len(pair_y_te)} rows): {pair_f1:.4f}"
    )
    print(classification_report(y_test, y_pred, target_names=["Safe (0)", "Scam/Phishing (1)"], digits=4))

    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(pipeline, MODEL_PATH, compress=3)
    size_kb = MODEL_PATH.stat().st_size / 1024
    print(f"Saved text model to {MODEL_PATH} ({size_kb:.1f} KB)")


if __name__ == "__main__":
    train_text_model()
