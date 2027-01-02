const DEFAULT_API_BASE_URL = 'https://zerorisk-one.vercel.app/api'
const DEFAULT_PORTAL_BASE_URL = 'https://zerorisk-one.vercel.app'
const WEBMAIL_HOSTS = new Set([
  'mail.google.com',
  'outlook.live.com',
  'outlook.office.com',
  'mail.yahoo.com',
])

const CONTEXT_SCAN_LINK_ID = 'zerorisk-scan-link'
const CONTEXT_SCAN_SELECTION_ID = 'zerorisk-scan-selection'

function enforceTrustedStorageAccess() {
  try {
    chrome.storage.session?.setAccessLevel?.({ accessLevel: 'TRUSTED_CONTEXTS' })
  } catch {
    // Ignore on browsers that do not implement setAccessLevel.
  }
  try {
    chrome.storage.local?.setAccessLevel?.({ accessLevel: 'TRUSTED_CONTEXTS' })
  } catch {
    // Ignore on browsers that do not implement setAccessLevel.
  }
}

enforceTrustedStorageAccess()

function normalizeBaseUrl(value, fallback) {
  const cleaned = String(value || '').trim().replace(/\/+$/, '')
  return cleaned || fallback
}

async function getStoredState() {
  const [localData, sessionData] = await Promise.all([
    chrome.storage.local.get(['apiBaseUrl', 'portalBaseUrl', 'lastScan']),
    chrome.storage.session.get(['authToken', 'user']),
  ])
  return {
    apiBaseUrl: normalizeBaseUrl(localData.apiBaseUrl, DEFAULT_API_BASE_URL),
    portalBaseUrl: normalizeBaseUrl(localData.portalBaseUrl, DEFAULT_PORTAL_BASE_URL),
    authToken: sessionData.authToken || null,
    user: sessionData.user || null,
    lastScan: localData.lastScan || null,
  }
}

function updateBadge(score) {
  if (typeof score !== 'number' || Number.isNaN(score)) {
    chrome.action.setBadgeText({ text: '' })
    return
  }
  const rounded = Math.max(0, Math.min(100, Math.round(score)))
  const color = rounded >= 70 ? '#e11d48' : rounded >= 30 ? '#d97706' : '#059669'
  chrome.action.setBadgeText({ text: String(rounded) })
  chrome.action.setBadgeBackgroundColor({ color })
}

async function extractErrorDetail(response, fallback) {
  try {
    const payload = await response.json()
    if (typeof payload?.detail === 'string' && payload.detail.trim()) {
      return payload.detail
    }
    if (Array.isArray(payload?.detail) && payload.detail.length > 0) {
      return payload.detail.map((item) => item?.msg || JSON.stringify(item)).join(' ')
    }
  } catch {
    // Ignore non-JSON error bodies.
  }
  return fallback
}

async function performApiRequest(path, options = {}, tokenOverride = null) {
  const state = await getStoredState()
  const token = tokenOverride || state.authToken
  const headers = { ...(options.headers || {}) }
  if (token) {
    headers.Authorization = `Bearer ${token}`
  }

  let response
  try {
    response = await fetch(`${state.apiBaseUrl}${path}`, {
      ...options,
      headers,
    })
  } catch {
    return {
      ok: false,
      status: 0,
      error: `Unable to reach ZeroRisk API at ${state.apiBaseUrl}.`,
    }
  }

  if (response.status === 401 && !path.includes('/auth/')) {
    await Promise.all([
      chrome.storage.session.remove(['authToken', 'user']),
      chrome.storage.local.remove(['authToken', 'user']),
    ])
    updateBadge(null)
    return {
      ok: false,
      status: 401,
      error: 'Session expired. Sign in again via the ZeroRisk extension icon.',
    }
  }

  if (!response.ok) {
    const detail = await extractErrorDetail(response, `Request failed (${response.status}).`)
    return { ok: false, status: response.status, error: detail }
  }

  const data = await response.json()
  return { ok: true, status: response.status, data }
}

async function performApiPost(path, body, tokenOverride = null) {
  return performApiRequest(
    path,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    },
    tokenOverride,
  )
}

function dataUrlToBlob(dataUrl) {
  const [header, b64] = String(dataUrl || '').split(',')
  const mimeMatch = header?.match(/data:([^;]+);base64/i)
  const mimeType = mimeMatch ? mimeMatch[1] : 'image/jpeg'
  const binary = atob(b64 || '')
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i)
  }
  return { blob: new Blob([bytes], { type: mimeType }), mimeType }
}

async function runQuickScan(channel, content, domSignals = null) {
  const cleaned = String(content || '').trim()
  if (!cleaned) {
    return { ok: false, status: 400, error: 'Nothing to scan.' }
  }
  const state = await getStoredState()
  if (!state.authToken) {
    return {
      ok: false,
      status: 401,
      error: 'Sign in via the ZeroRisk extension icon to scan.',
    }
  }

  const payload = { channel, content: cleaned }
  if (domSignals && typeof domSignals === 'object') {
    payload.dom_signals = domSignals
  }

  const res = await performApiPost('/reports/quick-scan', payload)
  if (res.ok) {
    const stored = domSignals ? { ...res.data, dom_signals: domSignals } : res.data
    await chrome.storage.local.set({ lastScan: stored })
    updateBadge(res.data?.risk_score)
    return { ...res, data: stored }
  }
  return res
}

async function runVisualBrandCheck(dataUrl, tabUrl) {
  const state = await getStoredState()
  if (!state.authToken) {
    return {
      ok: false,
      status: 401,
      error: 'Sign in via the ZeroRisk extension icon to run visual brand checks.',
    }
  }
  if (!dataUrl || !String(dataUrl).startsWith('data:image/')) {
    return { ok: false, status: 400, error: 'Could not capture active browser tab image.' }
  }

  const { blob, mimeType } = dataUrlToBlob(dataUrl)
  const ext = mimeType === 'image/png' ? 'png' : 'jpg'
  const formData = new FormData()
  formData.append('file', blob, `tab-visual-check.${ext}`)
  formData.append(
    'context_note',
    `Browser tab visual brand spoofing check for URL: ${String(tabUrl || '').slice(0, 420)}`,
  )

  const res = await performApiRequest('/reports/submit-image', {
    method: 'POST',
    body: formData,
  })
  if (res.ok) {
    const tagged = { ...res.data, source_url: tabUrl }
    await chrome.storage.local.set({ lastScan: tagged })
    updateBadge(res.data?.risk_score)
    return { ...res, data: tagged }
  }
  return res
}

function detectSelectionChannel(selectionText, tabUrl) {
  const trimmed = String(selectionText || '').trim()
  if (/^(https?:\/\/|www\.)/i.test(trimmed)) {
    return 'url'
  }
  try {
    const host = new URL(tabUrl || '').hostname.toLowerCase()
    if (WEBMAIL_HOSTS.has(host)) {
      return 'email'
    }
  } catch {
    // Ignore malformed tab URLs.
  }
  return 'sms'
}

async function sendOverlayMessage(tabId, message) {
  try {
    await chrome.tabs.sendMessage(tabId, message)
  } catch {
    // Tab may have navigated or blocked messaging.
  }
}

chrome.runtime.onInstalled.addListener(() => {
  enforceTrustedStorageAccess()
  chrome.storage.local.remove(['authToken', 'user'])
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({
      id: CONTEXT_SCAN_LINK_ID,
      title: 'Scan Link with ZeroRisk',
      contexts: ['link'],
    })
    chrome.contextMenus.create({
      id: CONTEXT_SCAN_SELECTION_ID,
      title: 'Scan Highlighted Text with ZeroRisk',
      contexts: ['selection'],
    })
  })
})

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  if (!tab?.id) return

  let channel = 'url'
  let content = ''
  if (info.menuItemId === CONTEXT_SCAN_LINK_ID && info.linkUrl) {
    channel = 'url'
    content = info.linkUrl
  } else if (info.menuItemId === CONTEXT_SCAN_SELECTION_ID && info.selectionText) {
    content = info.selectionText.trim()
    channel = detectSelectionChannel(content, tab.url)
  } else {
    return
  }

  try {
    await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      files: ['content_overlay.js'],
    })
  } catch {
    return
  }

  const state = await getStoredState()
  await sendOverlayMessage(tab.id, {
    type: 'ZERORISK_OVERLAY_UPDATE',
    state: 'LOADING',
    channel,
    content,
    portalBaseUrl: state.portalBaseUrl,
  })

  if (!state.authToken) {
    await sendOverlayMessage(tab.id, {
      type: 'ZERORISK_OVERLAY_UPDATE',
      state: 'UNAUTHENTICATED',
      channel,
      content,
      message: 'Sign in via the ZeroRisk extension icon to scan.',
      portalBaseUrl: state.portalBaseUrl,
    })
    return
  }

  const res = await runQuickScan(channel, content)
  if (!res.ok) {
    await sendOverlayMessage(tab.id, {
      type: 'ZERORISK_OVERLAY_UPDATE',
      state: res.status === 401 ? 'UNAUTHENTICATED' : 'ERROR',
      channel,
      content,
      message: res.error,
      portalBaseUrl: state.portalBaseUrl,
    })
    return
  }

  await sendOverlayMessage(tab.id, {
    type: 'ZERORISK_OVERLAY_UPDATE',
    state: 'RESULT',
    scan: res.data,
    portalBaseUrl: state.portalBaseUrl,
  })
})

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  ;(async () => {
    const type = message?.type
    if (type === 'GET_STATE') {
      sendResponse({ ok: true, state: await getStoredState() })
      return
    }

    if (type === 'SAVE_SETTINGS') {
      const apiBaseUrl = normalizeBaseUrl(message.apiBaseUrl, DEFAULT_API_BASE_URL)
      const portalBaseUrl = normalizeBaseUrl(message.portalBaseUrl, DEFAULT_PORTAL_BASE_URL)
      await chrome.storage.local.set({ apiBaseUrl, portalBaseUrl })
      sendResponse({ ok: true, state: await getStoredState() })
      return
    }

    if (type === 'AUTH_LOGIN') {
      const res = await performApiPost('/auth/login', {
        email: String(message.email || '').trim(),
        password: String(message.password || ''),
      })
      if (!res.ok) {
        sendResponse(res)
        return
      }
      await chrome.storage.session.set({
        authToken: res.data.access_token,
        user: res.data.user,
      })
      await chrome.storage.local.remove(['authToken', 'user'])
      sendResponse({ ok: true, state: await getStoredState() })
      return
    }

    if (type === 'AUTH_LOGOUT') {
      await Promise.all([
        chrome.storage.session.remove(['authToken', 'user']),
        chrome.storage.local.remove(['authToken', 'user', 'lastScan']),
      ])
      updateBadge(null)
      sendResponse({ ok: true, state: await getStoredState() })
      return
    }

    if (type === 'QUICK_SCAN') {
      sendResponse(
        await runQuickScan(message.channel || 'url', message.content, message.domSignals || null),
      )
      return
    }

    if (type === 'VISUAL_BRAND_CHECK') {
      sendResponse(await runVisualBrandCheck(message.dataUrl, message.tabUrl))
      return
    }

    if (type === 'SUBMIT_REPORT') {
      const payload = {
        channel: message.channel || 'url',
        content: String(message.content || '').trim(),
      }
      if (message.domSignals && typeof message.domSignals === 'object') {
        payload.dom_signals = message.domSignals
      }
      const res = await performApiPost('/reports/submit', payload)
      sendResponse(res)
      return
    }

    if (type === 'OPEN_PORTAL') {
      const state = await getStoredState()
      const suffix = String(message.path || '/my-reports')
      await chrome.tabs.create({ url: `${state.portalBaseUrl}${suffix}` })
      sendResponse({ ok: true })
      return
    }

    sendResponse({ ok: false, error: 'Unsupported message type.' })
  })()
  return true
})
