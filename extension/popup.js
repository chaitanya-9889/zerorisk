const RESTRICTED_PREFIXES = [
  'chrome://',
  'chrome-extension://',
  'edge://',
  'about:',
  'devtools://',
  'view-source:',
]

let currentState = null
let activeTabUrl = ''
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

function renderScanResult(scan) {
  if (!scan) {
    hideEl(resultPanel)
    return
  }
  currentScan = scan
  showEl(resultPanel)
  hideEl(reportConfirmation)
  reportThreatBtn.disabled = false
  reportThreatBtn.textContent = 'Report Threat to ZeroRisk'

  const score = Math.max(0, Math.min(100, Math.round(Number(scan.risk_score || 0))))
  const level = scan.risk_level || (score >= 70 ? 'High' : score >= 30 ? 'Medium' : 'Low')
  const toneClass = score >= 70 ? 'tone-high' : score >= 30 ? 'tone-medium' : 'tone-low'
  const fillColor = score >= 70 ? '#fb7185' : score >= 30 ? '#fbbf24' : '#34d399'

  resultScore.textContent = `${score} / 100`
  resultScore.className = `score-value ${toneClass}`
  resultLevel.textContent = `${level} Risk`
  resultLevel.className = `pill ${toneClass}`
  resultMeterFill.style.width = `${score}%`
  resultMeterFill.style.background = fillColor

  resultBadges.textContent = ''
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

  resultFlags.textContent = ''
  const topFeatures = (scan.risk_features || []).slice(0, 4)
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

    if (state.lastScan && (!activeTabUrl || state.lastScan.content === activeTabUrl)) {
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
  const url = tabs?.[0]?.url || ''
  activeTabUrl = url

  if (isRestrictedUrl(url)) {
    tabUrlDisplay.textContent = url || 'Internal browser page'
    showEl(
      tabRestrictedMsg,
      'Browser internal pages cannot be scanned directly. Navigate to a website or right-click links/messages on any page.',
    )
    scanTabBtn.disabled = true
  } else {
    tabUrlDisplay.textContent = url
    hideEl(tabRestrictedMsg)
    scanTabBtn.disabled = false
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
  const base = currentState?.portalBaseUrl || 'http://localhost:5173'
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
  scanTabBtn.textContent = 'Analyzing Tab...'

  const res = await sendRuntimeMessage({
    type: 'QUICK_SCAN',
    channel: 'url',
    content: activeTabUrl,
  })

  scanTabBtn.disabled = false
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

reportThreatBtn.addEventListener('click', async () => {
  if (!currentScan) return
  hideEl(scanError)
  reportThreatBtn.disabled = true
  reportThreatBtn.textContent = 'Submitting report...'

  const res = await sendRuntimeMessage({
    type: 'SUBMIT_REPORT',
    channel: currentScan.channel || 'url',
    content: currentScan.content,
  })

  if (!res.ok) {
    reportThreatBtn.disabled = false
    reportThreatBtn.textContent = 'Report Threat to ZeroRisk'
    showEl(scanError, res.error || 'Could not submit report.')
    return
  }

  const reportId = res.data?.id
  reportThreatBtn.textContent = `Reported (#${reportId})`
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
    const base = currentState?.portalBaseUrl || 'http://localhost:5173'
    chrome.tabs.create({ url: `${base}/my-reports` })
  })
  reportConfirmation.appendChild(portalLink)
  showEl(reportConfirmation)
})

;(async () => {
  await loadActiveTab()
  const res = await sendRuntimeMessage({ type: 'GET_STATE' })
  if (res.ok) {
    applyState(res.state)
  }
})()
