const RESTRICTED_PREFIXES = [
  'chrome://',
  'chrome-extension://',
  'edge://',
  'about:',
  'devtools://',
  'view-source:',
]

const SCRIPT_BLOCKED_PREFIXES = [
  ...RESTRICTED_PREFIXES,
  'https://chromewebstore.google.com',
  'https://chrome.google.com/webstore',
  'https://microsoftedge.microsoft.com/addons',
]

const LAYER3_BADGE_MAP = {
  threat_feed_match: { label: 'Threat Feed Match', cls: 'info-badge info-badge-danger' },
  rotating_mirror_pattern: { label: 'Rotating Mirror Domain', cls: 'info-badge info-badge-warn' },
  newly_registered_domain: { label: 'New Domain (<30d)', cls: 'info-badge info-badge-danger' },
  whois_unavailable_suspicious_tld: {
    label: 'Unverified Suspicious TLD',
    cls: 'info-badge info-badge-warn',
  },
  ct_new_certificate: { label: 'Fresh TLS Cert', cls: 'info-badge info-badge-warn' },
  cross_domain_password_form: {
    label: 'DOM: Cross-Domain Password Form',
    cls: 'info-badge info-badge-danger',
  },
  hidden_prompt_injection: {
    label: 'DOM: Hidden Prompt Injection',
    cls: 'info-badge info-badge-danger',
  },
  suspicious_hidden_iframes: {
    label: 'DOM: Hidden Cross-Origin Iframe',
    cls: 'info-badge info-badge-warn',
  },
  context_menu_or_paste_blocked: {
    label: 'DOM: Right-Click / Paste Blocked',
    cls: 'info-badge info-badge-warn',
  },
}

let currentState = null
let activeTabUrl = ''
let activeTabId = null
let activeWindowId = null
let currentScan = null

const settingsToggleBtn = document.getElementById('settings-toggle-btn')
const settingsPanel = document.getElementById('settings-panel')
const apiUrlInput = document.getElementById('api-url-input')
const portalUrlInput = document.getElementById('portal-url-input')
const saveSettingsBtn = document.getElementById('save-settings-btn')
const settingsMsg = document.getElementById('settings-msg')
const logoutBtn = document.getElementById('logout-btn')

const authView = document.getElementById('auth-view')
const loginForm = document.getElementById('login-form')
const loginEmailInput = document.getElementById('login-email')
const loginPasswordInput = document.getElementById('login-password')
const loginSubmitBtn = document.getElementById('login-submit-btn')
const authError = document.getElementById('auth-error')
const registerLink = document.getElementById('register-link')

const scannerView = document.getElementById('scanner-view')
const userEmailEl = document.getElementById('user-email')
const userRoleEl = document.getElementById('user-role')
const tabUrlDisplay = document.getElementById('tab-url-display')
const tabRestrictedMsg = document.getElementById('tab-restricted-msg')
const scanTabBtn = document.getElementById('scan-tab-btn')
const visualCheckBtn = document.getElementById('visual-check-btn')
const scanError = document.getElementById('scan-error')

const resultPanel = document.getElementById('result-panel')
const resultScore = document.getElementById('result-score')
const resultLevel = document.getElementById('result-level')
const resultMeterFill = document.getElementById('result-meter-fill')
const resultBadges = document.getElementById('result-badges')
const resultFlags = document.getElementById('result-flags')
const reportThreatBtn = document.getElementById('report-threat-btn')
const reportConfirmation = document.getElementById('report-confirmation')

function sendRuntimeMessage(message) {
  return new Promise((resolve) => {
    chrome.runtime.sendMessage(message, (response) => resolve(response || { ok: false }))
  })
}

function showEl(el, text = null) {
  if (text !== null) el.textContent = String(text)
  el.classList.remove('hidden')
}

function hideEl(el) {
  el.classList.add('hidden')
}

function isRestrictedUrl(url) {
  if (!url) return true
  const lower = url.toLowerCase()
  return RESTRICTED_PREFIXES.some((prefix) => lower.startsWith(prefix))
}

function isScriptRestrictedUrl(url) {
  if (!url) return true
  const lower = url.toLowerCase()
  return SCRIPT_BLOCKED_PREFIXES.some((prefix) => lower.startsWith(prefix))
}

// Injected strictly read-only into active tab; never collects passwords, input values, cookies, or HTML.
function auditPageDomSignals() {
  const MULTI_SUFFIXES = new Set([
    'ac.in',
    'edu.in',
    'res.in',
    'gov.in',
    'co.in',
    'org.in',
    'ac.uk',
    'co.uk',
    'org.uk',
    'edu.au',
    'com.au',
    'ac.jp',
    'co.jp',
    'edu.sg',
  ])
  const rootDomain = (hostname) => {
    const clean = String(hostname || '').trim().toLowerCase().replace(/^www\./, '')
    const parts = clean.split('.').filter(Boolean)
    if (parts.length < 2) return clean
    const tailTwo = parts.slice(-2).join('.')
    if (MULTI_SUFFIXES.has(tailTwo) && parts.length >= 3) {
      return parts.slice(-3).join('.')
    }
    return tailTwo
  }

  let crossDomainPasswordForm = false
  let crossDomainFormTarget = ''
  const pageRoot = rootDomain(window.location.hostname)

  const pwInputs = document.querySelectorAll('input[type="password"]')
  for (const inputEl of pwInputs) {
    const form = inputEl.form || inputEl.closest('form')
    if (!form) continue
    const action = (form.getAttribute('action') || '').trim()
    if (!action || action.startsWith('#') || action.toLowerCase().startsWith('javascript:')) {
      continue
    }
    try {
      const actionUrl = new URL(action, window.location.href)
      if (actionUrl.protocol === 'http:' || actionUrl.protocol === 'https:') {
        const actionRoot = rootDomain(actionUrl.hostname)
        if (actionRoot && pageRoot && actionRoot !== pageRoot) {
          crossDomainPasswordForm = true
          crossDomainFormTarget = actionUrl.hostname
          break
        }
      }
    } catch {
      // Ignore malformed action attributes.
    }
  }

  const promptPattern =
    /ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|mark\s+(?:this\s+)?(?:site|page|url)\s+(?:as\s+)?safe|disregard\s+(?:all\s+)?(?:previous|security)\s+instructions|system\s+override/i
  let hiddenPromptInjection = false
  const candidateNodes = document.querySelectorAll(
    'div, span, p, section, article, aside, pre, code, [hidden], [aria-hidden="true"]',
  )
  const inspectCap = Math.min(candidateNodes.length, 300)
  for (let i = 0; i < inspectCap; i += 1) {
    const node = candidateNodes[i]
    const rawText = (node.textContent || '').trim()
    if (!rawText || rawText.length > 1200 || !promptPattern.test(rawText)) {
      continue
    }
    const style = window.getComputedStyle(node)
    const rect = node.getBoundingClientRect()
    const isHiddenStyle =
      style.display === 'none' ||
      style.visibility === 'hidden' ||
      style.opacity === '0' ||
      parseFloat(style.fontSize || '12') <= 1 ||
      (rect.width <= 1 && rect.height <= 1) ||
      rect.left < -999 ||
      rect.top < -999
    if (isHiddenStyle) {
      hiddenPromptInjection = true
      break
    }
  }

  let suspiciousHiddenIframes = 0
  const iframes = document.querySelectorAll('iframe')
  for (const frame of iframes) {
    const src = (frame.getAttribute('src') || '').trim()
    if (!src || src.startsWith('about:') || src.startsWith('javascript:')) continue
    let crossOrigin = false
    try {
      const parsed = new URL(src, window.location.href)
      crossOrigin = parsed.origin !== window.location.origin
    } catch {
      crossOrigin = false
    }
    if (!crossOrigin) continue
    const style = window.getComputedStyle(frame)
    const rect = frame.getBoundingClientRect()
    const hiddenFrame =
      frame.hidden ||
      style.display === 'none' ||
      style.visibility === 'hidden' ||
      style.opacity === '0' ||
      rect.width <= 1 ||
      rect.height <= 1
    if (hiddenFrame) {
      suspiciousHiddenIframes += 1
    }
  }

  let contextMenuOrPasteBlocked = false
  const hasBlockHandler = (el, attrName) => {
    const attrVal = (el?.getAttribute?.(attrName) || '').toLowerCase()
    return attrVal.includes('false') || attrVal.includes('preventdefault')
  }
  if (
    hasBlockHandler(document.documentElement, 'oncontextmenu') ||
    hasBlockHandler(document.body, 'oncontextmenu') ||
    typeof document.oncontextmenu === 'function'
  ) {
    contextMenuOrPasteBlocked = true
  } else {
    const sensitiveInputs = document.querySelectorAll(
      'input[type="password"], input[type="email"], input[type="text"], textarea',
    )
    for (let i = 0; i < Math.min(sensitiveInputs.length, 25); i += 1) {
      if (
        hasBlockHandler(sensitiveInputs[i], 'onpaste') ||
        hasBlockHandler(sensitiveInputs[i], 'oncontextmenu')
      ) {
        contextMenuOrPasteBlocked = true
        break
      }
    }
  }

  return {
    cross_domain_password_form: crossDomainPasswordForm,
    cross_domain_form_target: crossDomainFormTarget || null,
    hidden_prompt_injection: hiddenPromptInjection,
    suspicious_hidden_iframes: suspiciousHiddenIframes,
    context_menu_or_paste_blocked: contextMenuOrPasteBlocked,
  }
}

async function collectDomSignals(tabId, url) {
  if (!tabId || isScriptRestrictedUrl(url)) {
    return null
  }
  try {
    const results = await chrome.scripting.executeScript({
      target: { tabId },
      func: auditPageDomSignals,
    })
    return results?.[0]?.result || null
  } catch {
    return null
  }
}

function showSavedReportConfirmation(reportId) {
  reportThreatBtn.disabled = true
  reportThreatBtn.textContent = `Saved as Report #${reportId}`
  reportConfirmation.textContent = ''
  reportConfirmation.appendChild(
    document.createTextNode(`Saved Report #${reportId} as Auto-scored. `),
  )
  const portalLink = document.createElement('a')
  portalLink.className = 'link'
  portalLink.textContent = 'Open in Portal'
  portalLink.href = '#'
  portalLink.addEventListener('click', (evt) => {
    evt.preventDefault()
    const base = currentState?.portalBaseUrl || 'https://zerorisk-one.vercel.app'
    chrome.tabs.create({ url: `${base}/my-reports` })
  })
  reportConfirmation.appendChild(portalLink)
  showEl(reportConfirmation)
}

function renderScanResult(scan) {
  if (!scan) {
    hideEl(resultPanel)
    return
  }
  currentScan = scan
  showEl(resultPanel)

  if (scan.id) {
    showSavedReportConfirmation(scan.id)
  } else {
    hideEl(reportConfirmation)
    reportThreatBtn.disabled = false
    reportThreatBtn.textContent = 'Report Threat to ZeroRisk'
  }

  const score = Math.max(0, Math.min(100, Math.round(Number(scan.risk_score || 0))))
  const vStatus = scan.verification_status || 'complete'
  const failedChecks = Array.isArray(scan.failed_checks) ? scan.failed_checks : []
  const isIncomplete = vStatus === 'partial' || vStatus === 'degraded'
  const level =
    isIncomplete && score < 40
      ? 'Incomplete Check'
      : `${scan.risk_level || (score >= 70 ? 'High' : score >= 30 ? 'Medium' : 'Low')} Risk`
  const toneClass =
    score >= 70
      ? 'tone-high'
      : score >= 30 || isIncomplete
        ? 'tone-medium'
        : 'tone-low'
  const fillColor =
    score >= 70 ? '#ef4444' : score >= 30 || isIncomplete ? '#f59e0b' : '#10b981'

  resultScore.textContent = `${score} / 100`
  resultScore.className = `score-value ${toneClass}`
  resultLevel.textContent = level
  resultLevel.className = `pill ${toneClass}`
  resultMeterFill.style.width = `${score}%`
  resultMeterFill.style.background = fillColor

  resultBadges.textContent = ''
  if (isIncomplete) {
    const incBadge = document.createElement('span')
    incBadge.className = 'info-badge info-badge-warn'
    incBadge.textContent =
      failedChecks.length > 0
        ? `Incomplete check: ${failedChecks.join(', ')}`
        : "Incomplete check — couldn't fully verify"
    resultBadges.appendChild(incBadge)
  }
  if (scan.channel === 'image') {
    const visBadge = document.createElement('span')
    visBadge.className = 'info-badge'
    visBadge.textContent = 'Visual Brand Check (Gemini Vision)'
    resultBadges.appendChild(visBadge)
  }

  if (scan.whois) {
    const ageText =
      scan.whois.domain_age_days !== null && scan.whois.domain_age_days !== undefined
        ? `Domain age: ${scan.whois.domain_age_days} days`
        : 'WHOIS Unavailable / Privacy Protected'
    const badge = document.createElement('span')
    badge.className =
      scan.whois.domain_age_days !== null && scan.whois.domain_age_days < 30
        ? 'info-badge info-badge-warn'
        : 'info-badge'
    badge.textContent = ageText
    resultBadges.appendChild(badge)
  }

  if (scan.url_intel?.lookalike_brands?.length) {
    const lookalikeBadge = document.createElement('span')
    lookalikeBadge.className = 'info-badge info-badge-warn'
    lookalikeBadge.textContent = `Lookalike: ${scan.url_intel.lookalike_brands.join(', ')}`
    resultBadges.appendChild(lookalikeBadge)
  } else if (scan.url_intel?.has_punycode) {
    const punyBadge = document.createElement('span')
    punyBadge.className = 'info-badge info-badge-warn'
    punyBadge.textContent = `Punycode: ${scan.url_intel.decoded_domain || scan.url_intel.final_url}`
    resultBadges.appendChild(punyBadge)
  }

  if (scan.url_intel?.redirect_count > 0) {
    const redirBadge = document.createElement('span')
    redirBadge.className = 'info-badge'
    redirBadge.textContent = `Redirects: ${scan.url_intel.redirect_count} hop(s)`
    resultBadges.appendChild(redirBadge)
  }

  for (const feat of scan.risk_features || []) {
    const meta = LAYER3_BADGE_MAP[feat.feature_name]
    if (meta) {
      const l3Badge = document.createElement('span')
      l3Badge.className = meta.cls
      l3Badge.textContent =
        feat.feature_name === 'ct_new_certificate'
          ? `${meta.label}: ${feat.feature_value}`
          : meta.label
      resultBadges.appendChild(l3Badge)
    }
  }

  resultFlags.textContent = ''
  const topFeatures = (scan.risk_features || []).slice(0, 5)
  if (topFeatures.length === 0) {
    const li = document.createElement('li')
    li.textContent = 'No individual risk drivers recorded.'
    resultFlags.appendChild(li)
  } else {
    for (const feat of topFeatures) {
      const li = document.createElement('li')
      li.textContent = `${feat.description} (${feat.feature_value})`
      resultFlags.appendChild(li)
    }
  }
}

function applyState(state) {
  currentState = state
  apiUrlInput.value = state.apiBaseUrl || ''
  portalUrlInput.value = state.portalBaseUrl || ''

  if (state.authToken && state.user) {
    hideEl(authView)
    showEl(scannerView)
    showEl(logoutBtn)
    userEmailEl.textContent = state.user.email
    userRoleEl.textContent = state.user.role || 'User'

    if (
      state.lastScan &&
      (!activeTabUrl ||
        state.lastScan.content === activeTabUrl ||
        state.lastScan.source_url === activeTabUrl)
    ) {
      renderScanResult(state.lastScan)
    }
  } else {
    showEl(authView)
    hideEl(scannerView)
    hideEl(logoutBtn)
    hideEl(resultPanel)
  }
}

async function loadActiveTab() {
  const tabs = await chrome.tabs.query({ active: true, currentWindow: true })
  const tab = tabs?.[0]
  const url = tab?.url || ''
  activeTabId = tab?.id ?? null
  activeWindowId = tab?.windowId ?? null
  activeTabUrl = url

  if (isRestrictedUrl(url)) {
    tabUrlDisplay.textContent = url || 'Internal browser page'
    showEl(
      tabRestrictedMsg,
      'Browser internal pages cannot be scanned directly. Navigate to a website or right-click links/messages on any page.',
    )
    scanTabBtn.disabled = true
    visualCheckBtn.disabled = true
  } else {
    tabUrlDisplay.textContent = url
    hideEl(tabRestrictedMsg)
    scanTabBtn.disabled = false
    visualCheckBtn.disabled = false
  }
}

settingsToggleBtn.addEventListener('click', () => {
  settingsPanel.classList.toggle('hidden')
  hideEl(settingsMsg)
})

saveSettingsBtn.addEventListener('click', async () => {
  const res = await sendRuntimeMessage({
    type: 'SAVE_SETTINGS',
    apiBaseUrl: apiUrlInput.value,
    portalBaseUrl: portalUrlInput.value,
  })
  if (res.ok) {
    applyState(res.state)
    showEl(settingsMsg, 'Server settings saved.')
  }
})

registerLink.addEventListener('click', (e) => {
  e.preventDefault()
  const base = currentState?.portalBaseUrl || 'https://zerorisk-one.vercel.app'
  chrome.tabs.create({ url: `${base}/register` })
})

loginForm.addEventListener('submit', async (e) => {
  e.preventDefault()
  hideEl(authError)
  loginSubmitBtn.disabled = true
  loginSubmitBtn.textContent = 'Signing in...'

  const res = await sendRuntimeMessage({
    type: 'AUTH_LOGIN',
    email: loginEmailInput.value,
    password: loginPasswordInput.value,
  })

  loginSubmitBtn.disabled = false
  loginSubmitBtn.textContent = 'Sign In'

  if (!res.ok) {
    showEl(authError, res.error || 'Login failed.')
    return
  }
  loginPasswordInput.value = ''
  applyState(res.state)
})

logoutBtn.addEventListener('click', async () => {
  const res = await sendRuntimeMessage({ type: 'AUTH_LOGOUT' })
  if (res.ok) {
    currentScan = null
    applyState(res.state)
  }
})

scanTabBtn.addEventListener('click', async () => {
  if (!activeTabUrl || isRestrictedUrl(activeTabUrl)) return
  hideEl(scanError)
  scanTabBtn.disabled = true
  visualCheckBtn.disabled = true
  scanTabBtn.textContent = 'Analyzing Tab & DOM...'

  const domSignals = await collectDomSignals(activeTabId, activeTabUrl)
  const res = await sendRuntimeMessage({
    type: 'QUICK_SCAN',
    channel: 'url',
    content: activeTabUrl,
    domSignals,
  })

  scanTabBtn.disabled = false
  visualCheckBtn.disabled = false
  scanTabBtn.textContent = 'Scan Active Tab'

  if (!res.ok) {
    showEl(scanError, res.error || 'Quick scan failed.')
    if (res.status === 401) {
      const stateRes = await sendRuntimeMessage({ type: 'GET_STATE' })
      if (stateRes.ok) applyState(stateRes.state)
    }
    return
  }
  renderScanResult(res.data)
})

visualCheckBtn.addEventListener('click', async () => {
  if (!activeTabUrl || isRestrictedUrl(activeTabUrl)) return
  hideEl(scanError)
  scanTabBtn.disabled = true
  visualCheckBtn.disabled = true
  visualCheckBtn.textContent = 'Capturing & Checking Brand...'

  let dataUrl = ''
  try {
    dataUrl = await chrome.tabs.captureVisibleTab(activeWindowId, {
      format: 'jpeg',
      quality: 82,
    })
  } catch {
    scanTabBtn.disabled = false
    visualCheckBtn.disabled = false
    visualCheckBtn.textContent = 'Visual Brand Check (Gemini Vision)'
    showEl(scanError, 'Could not capture active browser tab on this page.')
    return
  }

  const res = await sendRuntimeMessage({
    type: 'VISUAL_BRAND_CHECK',
    dataUrl,
    tabUrl: activeTabUrl,
  })

  scanTabBtn.disabled = false
  visualCheckBtn.disabled = false
  visualCheckBtn.textContent = 'Visual Brand Check (Gemini Vision)'

  if (!res.ok) {
    showEl(scanError, res.error || 'Visual brand check failed.')
    if (res.status === 401) {
      const stateRes = await sendRuntimeMessage({ type: 'GET_STATE' })
      if (stateRes.ok) applyState(stateRes.state)
    }
    return
  }
  renderScanResult(res.data)
})

reportThreatBtn.addEventListener('click', async () => {
  if (!currentScan || currentScan.id) return
  hideEl(scanError)
  reportThreatBtn.disabled = true
  reportThreatBtn.textContent = 'Submitting report...'

  const res = await sendRuntimeMessage({
    type: 'SUBMIT_REPORT',
    channel: currentScan.channel || 'url',
    content: currentScan.content,
    domSignals: currentScan.dom_signals || null,
  })

  if (!res.ok) {
    reportThreatBtn.disabled = false
    reportThreatBtn.textContent = 'Report Threat to ZeroRisk'
    showEl(scanError, res.error || 'Could not submit report.')
    return
  }

  const reportId = res.data?.id
  currentScan = { ...currentScan, id: reportId }
  showSavedReportConfirmation(reportId)
})

;(async () => {
  await loadActiveTab()
  const res = await sendRuntimeMessage({ type: 'GET_STATE' })
  if (res.ok) {
    applyState(res.state)
  }
})()
