"""Selenium 4 End-to-End browser tests for ZeroRisk (run with RUN_E2E=1)."""

from __future__ import annotations

import os
import uuid
from collections.abc import Generator
from typing import Any

import pytest
from sqlalchemy import delete, select

from app.core.security import hash_password
from app.database import SessionLocal
from app.models import Report, ReviewLog, RiskFeature, User, UserRole, WhoisData

pytestmark = pytest.mark.skipif(
    os.getenv("RUN_E2E") != "1",
    reason="Set RUN_E2E=1 with FastAPI and Vite servers running",
)

E2E_FRONTEND_URL = os.getenv("E2E_FRONTEND_URL", "http://localhost:5173").rstrip("/")
E2E_API_URL = os.getenv("E2E_API_URL", "http://127.0.0.1:8000").rstrip("/")


@pytest.fixture(scope="module")
def e2e_context() -> Generator[dict[str, Any], None, None]:
    """Seed isolated User, Analyst, and Admin accounts and remove all Neon artifacts afterward."""
    suffix = uuid.uuid4().hex[:10]
    password = "StrongE2EPassword123!"
    user_email = f"e2e_user_{suffix}@example.com"
    analyst_email = f"e2e_analyst_{suffix}@example.com"
    admin_email = f"e2e_admin_{suffix}@example.com"
    url_token = f"paypa1-secure-verify-e2e-{suffix}"
    e2e_domain = f"{url_token}.xyz"
    e2e_url = f"https://{e2e_domain}/login"

    created_user_ids: list[int] = []
    with SessionLocal() as db:
        u = User(email=user_email, password_hash=hash_password(password), role=UserRole.USER)
        a = User(email=analyst_email, password_hash=hash_password(password), role=UserRole.ANALYST)
        ad = User(email=admin_email, password_hash=hash_password(password), role=UserRole.ADMIN)
        db.add_all([u, a, ad])
        db.commit()
        created_user_ids.extend([u.id, a.id, ad.id])

    try:
        yield {
            "password": password,
            "user_email": user_email,
            "analyst_email": analyst_email,
            "admin_email": admin_email,
            "url_token": url_token,
            "e2e_domain": e2e_domain,
            "e2e_url": e2e_url,
            "api_url": E2E_API_URL,
        }
    finally:
        with SessionLocal() as db:
            report_ids = list(
                db.scalars(select(Report.id).where(Report.user_id.in_(created_user_ids))).all()
            )
            if report_ids:
                db.execute(delete(ReviewLog).where(ReviewLog.report_id.in_(report_ids)))
                db.execute(delete(RiskFeature).where(RiskFeature.report_id.in_(report_ids)))
                db.execute(delete(Report).where(Report.id.in_(report_ids)))
            db.execute(delete(WhoisData).where(WhoisData.domain == e2e_domain))
            if created_user_ids:
                db.execute(delete(User).where(User.id.in_(created_user_ids)))
            db.commit()


@pytest.fixture(scope="module")
def browser() -> Generator[Any, None, None]:
    """Create a Chrome WebDriver via Selenium 4 Manager (headless by default)."""
    from selenium import webdriver
    from selenium.webdriver.chrome.options import Options as ChromeOptions

    options = ChromeOptions()
    if os.getenv("E2E_HEADED") != "1":
        options.add_argument("--headless=new")
    options.add_argument("--window-size=1440,900")
    options.add_argument("--disable-gpu")
    options.add_argument("--no-sandbox")
    options.set_capability("goog:loggingPrefs", {"browser": "SEVERE"})

    driver = webdriver.Chrome(options=options)
    try:
        yield driver
    finally:
        driver.quit()


def _reset_session(driver: Any) -> None:
    driver.get(f"{E2E_FRONTEND_URL}/login")
    driver.execute_script("window.localStorage.clear(); window.sessionStorage.clear();")
    driver.delete_all_cookies()
    try:
        driver.get_log("browser")
    except Exception:
        pass
    driver.get(f"{E2E_FRONTEND_URL}/login")


def _login_via_ui(driver: Any, email: str, password: str) -> None:
    from selenium.common.exceptions import TimeoutException
    from selenium.webdriver.common.by import By
    from selenium.webdriver.support import expected_conditions as EC
    from selenium.webdriver.support.ui import WebDriverWait

    wait = WebDriverWait(driver, 15)
    email_el = wait.until(EC.visibility_of_element_located((By.ID, "login-email")))
    pw_el = wait.until(EC.visibility_of_element_located((By.ID, "login-password")))
    email_el.clear()
    email_el.send_keys(email)
    pw_el.clear()
    pw_el.send_keys(password)
    driver.find_element(By.CSS_SELECTOR, "form button[type='submit']").click()
    try:
        wait.until(lambda d: "/login" not in d.current_url)
    except TimeoutException as exc:
        alerts = [
            el.text.strip()
            for el in driver.find_elements(By.CSS_SELECTOR, "[role='alert']")
            if el.text.strip()
        ]
        alert_detail = f" | visible alert: {' ; '.join(alerts)}" if alerts else ""
        raise TimeoutException(
            f"Login redirect timed out (still at {driver.current_url}){alert_detail}"
        ) from exc


def test_e2e_01_user_auth_and_url_scan_risk_card(browser: Any, e2e_context: dict[str, Any]) -> None:
    """E2E-01: User logs in, scans lookalike URL, inspects RiskCard, and sees it in My Reports."""
    from selenium.webdriver.common.by import By
    from selenium.webdriver.support import expected_conditions as EC
    from selenium.webdriver.support.ui import WebDriverWait

    wait = WebDriverWait(browser, 20)
    _reset_session(browser)
    _login_via_ui(browser, e2e_context["user_email"], e2e_context["password"])

    browser.get(f"{E2E_FRONTEND_URL}/scan")
    url_input = wait.until(EC.visibility_of_element_located((By.ID, "scan-url-input")))
    url_input.clear()
    url_input.send_keys(e2e_context["e2e_url"])
    browser.find_element(By.CSS_SELECTOR, "form button[type='submit']").click()

    risk_card = wait.until(EC.visibility_of_element_located((By.CSS_SELECTOR, "[data-testid='risk-card']")))
    score_text = risk_card.find_element(By.CSS_SELECTOR, "[data-testid='risk-score-value']").text
    assert score_text.isdigit() and 0 <= int(score_text) <= 100
    assert risk_card.find_element(By.CSS_SELECTOR, "[data-testid='risk-features-list']").is_displayed()
    assert risk_card.find_element(By.CSS_SELECTOR, "[data-testid='whois-panel']").is_displayed()
    assert risk_card.find_element(By.CSS_SELECTOR, "[data-testid='url-intel-panel']").is_displayed()

    browser.get(f"{E2E_FRONTEND_URL}/my-reports")
    wait.until(EC.visibility_of_element_located((By.CSS_SELECTOR, "[data-testid='my-report-item']")))
    assert e2e_context["e2e_domain"] in browser.page_source


def test_e2e_02_analyst_triage_confirm_and_public_feed(
    browser: Any, e2e_context: dict[str, Any]
) -> None:
    """E2E-02: Analyst claims and confirms E2E report; anonymous visitor finds defanged threat on /feed."""
    from selenium.webdriver.common.by import By
    from selenium.webdriver.support import expected_conditions as EC
    from selenium.webdriver.support.ui import WebDriverWait

    wait = WebDriverWait(browser, 20)
    _reset_session(browser)
    _login_via_ui(browser, e2e_context["analyst_email"], e2e_context["password"])

    browser.get(f"{E2E_FRONTEND_URL}/analyst")
    search_box = wait.until(
        EC.visibility_of_element_located(
            (By.CSS_SELECTOR, "input[placeholder='Search domain, VPA, or content...']")
        )
    )
    search_box.clear()
    search_box.send_keys(e2e_context["url_token"])
    browser.find_element(By.XPATH, "//button[normalize-space()='Search']").click()

    queue_item = wait.until(
        EC.element_to_be_clickable(
            (
                By.XPATH,
                f"//button[@data-testid='analyst-queue-item' and contains(., '{e2e_context['url_token']}')]",
            )
        )
    )
    queue_item.click()

    claim_btn = wait.until(
        EC.element_to_be_clickable((By.XPATH, "//button[contains(., 'Claim for Review')]"))
    )
    claim_btn.click()
    wait.until(
        EC.visibility_of_element_located((By.CSS_SELECTOR, "[data-testid='analyst-action-success']"))
    )

    notes_box = wait.until(
        EC.visibility_of_element_located(
            (By.CSS_SELECTOR, "textarea[placeholder*='Enter required audit notes']")
        )
    )
    notes_box.clear()
    notes_box.send_keys("E2E verified PayPal lookalike phishing domain.")

    confirm_btn = wait.until(
        EC.element_to_be_clickable((By.XPATH, "//button[contains(., 'Confirm Scam')]"))
    )
    confirm_btn.click()
    wait.until(
        EC.text_to_be_present_in_element(
            (By.CSS_SELECTOR, "[data-testid='analyst-action-success']"),
            "confirmed",
        )
    )

    # Log out completely and visit public /feed unauthenticated.
    browser.find_element(By.CSS_SELECTOR, "[data-testid='nav-logout-btn']").click()
    wait.until(EC.url_contains("/login"))

    browser.get(f"{E2E_FRONTEND_URL}/feed")
    feed_search = wait.until(
        EC.visibility_of_element_located(
            (By.CSS_SELECTOR, "input[placeholder*='Search keyword, domain']")
        )
    )
    feed_search.clear()
    feed_search.send_keys(e2e_context["url_token"])
    browser.find_element(By.XPATH, "//button[normalize-space()='Search']").click()

    feed_card = wait.until(
        EC.visibility_of_element_located(
            (
                By.XPATH,
                f"//article[@data-testid='feed-threat-card' and contains(., '{e2e_context['url_token']}')]",
            )
        )
    )
    defanged_text = feed_card.find_element(By.CSS_SELECTOR, "[data-testid='feed-defanged-text']").text
    assert e2e_context["url_token"] in defanged_text
    assert "[.]" in defanged_text
    assert len(feed_card.find_elements(By.CSS_SELECTOR, f"a[href*='{e2e_context['url_token']}']")) == 0


def test_e2e_03_user_rbac_403_blocking(browser: Any, e2e_context: dict[str, Any]) -> None:
    """E2E-03: Standard User navigating to /analyst and /admin sees 403 restriction card."""
    from selenium.webdriver.common.by import By
    from selenium.webdriver.support import expected_conditions as EC
    from selenium.webdriver.support.ui import WebDriverWait

    wait = WebDriverWait(browser, 15)
    _reset_session(browser)
    _login_via_ui(browser, e2e_context["user_email"], e2e_context["password"])

    for restricted_path in ("/analyst", "/admin"):
        browser.get(f"{E2E_FRONTEND_URL}{restricted_path}")
        denied_card = wait.until(
            EC.visibility_of_element_located((By.CSS_SELECTOR, "[data-testid='access-denied-card']"))
        )
        assert "Access Restricted (403)" in denied_card.text
        assert len(browser.find_elements(By.CSS_SELECTOR, "[data-testid='admin-charts-grid']")) == 0
        assert len(browser.find_elements(By.XPATH, "//button[contains(., 'Confirm Scam')]")) == 0


def test_e2e_04_admin_analytics_dashboard_renders(browser: Any, e2e_context: dict[str, Any]) -> None:
    """E2E-04: Admin opens /admin and sees KPI cards + Recharts SVG charts with zero JS errors."""
    from selenium.webdriver.common.by import By
    from selenium.webdriver.support import expected_conditions as EC
    from selenium.webdriver.support.ui import WebDriverWait

    wait = WebDriverWait(browser, 20)
    _reset_session(browser)
    _login_via_ui(browser, e2e_context["admin_email"], e2e_context["password"])

    browser.get(f"{E2E_FRONTEND_URL}/admin")
    kpi_grid = wait.until(
        EC.visibility_of_element_located((By.CSS_SELECTOR, "[data-testid='admin-kpi-grid']"))
    )
    assert "Total Submissions" in kpi_grid.text

    charts_grid = wait.until(
        EC.visibility_of_element_located((By.CSS_SELECTOR, "[data-testid='admin-charts-grid']"))
    )
    wait.until(
        lambda d: len(charts_grid.find_elements(By.CSS_SELECTOR, ".recharts-wrapper svg")) >= 1
    )

    try:
        severe_logs = [
            entry
            for entry in browser.get_log("browser")
            if entry.get("level") == "SEVERE"
        ]
    except Exception:
        severe_logs = []
    assert severe_logs == [], f"Uncaught browser errors: {severe_logs}"
