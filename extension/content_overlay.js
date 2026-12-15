(() => {
  if (window.__zeroriskOverlayInstalled) {
    return
  }
  window.__zeroriskOverlayInstalled = true

  const HOST_ID = 'zerorisk-shield-host'
  let currentPayload = null

  function ensureShadowContainer() {
    let host = document.getElementById(HOST_ID)
    if (!host) {
      host = document.createElement('div')
      host.id = HOST_ID
      host.style.all = 'initial'
      host.style.position = 'fixed'
      host.style.right = '18px'
      host.style.bottom = '18px'
      host.style.zIndex = '2147483647'
      document.documentElement.appendChild(host)
    }

    let shadow = host.shadowRoot
    if (!shadow) {
      shadow = host.attachShadow({ mode: 'open' })
      const style = document.createElement('style')
      style.textContent = `
        :host { all: initial; }
        .zr-card {
          width: 340px;
          max-width: calc(100vw - 32px);
          background: #0f172a;
          color: #f8fafc;
          border: 1px solid #334155;
          border-radius: 14px;
          box-shadow: 0 20px 45px rgba(2, 6, 23, 0.72);
          font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
          font-size: 12px;
          line-height: 1.45;
          overflow: hidden;
        }
        .zr-header {
          display: flex;
          align-items: center;
          justify-content: space-between;
          padding: 10px 12px;
          background: #111c36;
          border-bottom: 1px solid #1e293b;
        }
        .zr-brand {
          display: flex;
          align-items: center;
          gap: 8px;
          font-weight: 700;
          font-size: 13px;
          color: #f8fafc;
        }
        .zr-badge-dot {
          width: 9px;
          height: 9px;
          border-radius: 999px;
          background: #22d3ee;
        }
        .zr-close {
          background: transparent;
          border: 1px solid #334155;
          color: #cbd5e1;
          border-radius: 7px;
          width: 24px;
          height: 24px;
          cursor: pointer;
          font-size: 14px;
          line-height: 1;
        }
        .zr-close:hover { color: #ffffff; border-color: #64748b; }
        .zr-body { padding: 12px; display: flex; flex-direction: column; gap: 10px; }
        .zr-meta {
          display: flex;
          align-items: center;
          gap: 6px;
          flex-wrap: wrap;
        }
        .zr-pill {
          display: inline-block;
          padding: 2px 8px;
          border-radius: 999px;
          font-size: 10px;
          font-weight: 700;
          text-transform: uppercase;
          border: 1px solid #334155;
          background: #1e293b;
          color: #cbd5e1;
        }
        .zr-preview {
          background: #020617;
          border: 1px solid #1e293b;
          border-radius: 8px;
          padding: 8px;
          font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
          font-size: 11px;
          color: #cbd5e1;
          word-break: break-all;
          max-height: 54px;
          overflow: hidden;
        }
        .zr-score-row {
          display: flex;
          align-items: center;
          justify-content: space-between;
          background: #020617;
          border: 1px solid #1e293b;
          border-radius: 10px;
          padding: 10px 12px;
        }
        .zr-score-num { font-size: 24px; font-weight: 800; }
        .zr-low { color: #34d399; border-color: rgba(52, 211, 153, 0.35); }
        .zr-medium { color: #fbbf24; border-color: rgba(251, 191, 36, 0.35); }
        .zr-high { color: #fb7185; border-color: rgba(251, 113, 133, 0.4); }
        .zr-alert {
          border-radius: 8px;
          padding: 7px 9px;
          font-size: 11px;
          background: rgba(245, 158, 11, 0.14);
          border: 1px solid rgba(245, 158, 11, 0.35);
          color: #fde68a;
        }
        .zr-flags {
          display: flex;
          flex-direction: column;
          gap: 6px;
        }
        .zr-flag {
          background: #020617;
          border: 1px solid #1e293b;
          border-radius: 8px;
          padding: 7px 9px;
          font-size: 11px;
          color: #e2e8f0;
        }
        .zr-btn {
          width: 100%;
          border: none;
          border-radius: 9px;
          padding: 9px 12px;
          font-weight: 700;
          font-size: 12px;
          cursor: pointer;
          background: #06b6d4;
          color: #020617;
        }
        .zr-btn:hover { background: #22d3ee; }
        .zr-btn:disabled { opacity: 0.65; cursor: not-allowed; }
        .zr-btn-secondary {
          background: #1e293b;
          color: #e2e8f0;
          border: 1px solid #334155;
        }
        .zr-muted { color: #94a3b8; font-size: 11px; }
      `
      shadow.appendChild(style)
      const root = document.createElement('div')
      root.id = 'zr-root'
      shadow.appendChild(root)
    }

    return shadow.getElementById('zr-root')
  }

  function removeOverlay() {
    const host = document.getElementById(HOST_ID)
    if (host) {
      host.remove()
    }
  }

  function el(tag, className, text = null) {
    const node = document.createElement(tag)
    if (className) node.className = className
    if (text !== null && text !== undefined) node.textContent = String(text)
    return node
  }

  function truncate(text, max = 140) {
    const str = String(text || '').trim()
    return str.length > max ? `${str.slice(0, max)}...` : str
  }

  function renderOverlay(payload) {
    currentPayload = payload
    const root = ensureShadowContainer()
    root.textContent = ''

    const card = el('div', 'zr-card')
    const header = el('div', 'zr-header')
    const brand = el('div', 'zr-brand')
    brand.appendChild(el('span', 'zr-badge-dot'))
    brand.appendChild(el('span', null, 'ZeroRisk Shield'))
    header.appendChild(brand)

    const closeBtn = el('button', 'zr-close', '×')
    closeBtn.type = 'button'
    closeBtn.setAttribute('aria-label', 'Close ZeroRisk overlay')
    closeBtn.addEventListener('click', removeOverlay)
    header.appendChild(closeBtn)
    card.appendChild(header)

    const body = el('div', 'zr-body')

    const channel = payload.scan?.channel || payload.channel || 'url'
    const rawContent = payload.scan?.content || payload.content || ''

    const meta = el('div', 'zr-meta')
    meta.appendChild(el('span', 'zr-pill', channel))
    body.appendChild(meta)

    if (rawContent) {
      body.appendChild(el('div', 'zr-preview', truncate(rawContent, 150)))
    }

    if (payload.state === 'LOADING') {
      body.appendChild(el('div', 'zr-muted', 'Analyzing with ZeroRisk ML, URL Intel & Gemini...'))
    } else if (payload.state === 'UNAUTHENTICATED' || payload.state === 'ERROR') {
      body.appendChild(
        el('div', 'zr-alert', payload.message || 'Unable to scan right now.'),
      )
    } else if (payload.state === 'RESULT' && payload.scan) {
      const scan = payload.scan
      const score = Math.round(Number(scan.risk_score || 0))
      const level = scan.risk_level || (score >= 70 ? 'High' : score >= 30 ? 'Medium' : 'Low')
      const toneClass = score >= 70 ? 'zr-high' : score >= 30 ? 'zr-medium' : 'zr-low'

      const scoreRow = el('div', `zr-score-row ${toneClass}`)
      scoreRow.appendChild(el('span', 'zr-score-num', `${score}/100`))
      scoreRow.appendChild(el('span', `zr-pill ${toneClass}`, `${level} Risk`))
      body.appendChild(scoreRow)

      if (channel === 'url') {
        const intel = scan.url_intel
        const whois = scan.whois
        const feedMatch = (scan.risk_features || []).find(
          (f) => f.feature_name === 'threat_feed_match',
        )
        if (feedMatch) {
          body.appendChild(
            el('div', 'zr-alert', `Active Threat Feed Match: ${feedMatch.feature_value}`),
          )
        } else if (intel?.lookalike_brands?.length) {
          body.appendChild(
            el(
              'div',
              'zr-alert',
              `Lookalike alert: impersonates ${intel.lookalike_brands.join(', ')}`,
            ),
          )
        } else if (intel?.has_punycode) {
          body.appendChild(
            el('div', 'zr-alert', `Punycode domain decoded: ${intel.decoded_domain || intel.final_url}`),
          )
        } else if (whois) {
          const ageText =
            whois.domain_age_days !== null && whois.domain_age_days !== undefined
              ? `Domain age: ${whois.domain_age_days} days (${whois.domain})`
              : `WHOIS: ${whois.status}`
          body.appendChild(el('div', 'zr-muted', ageText))
        }
      }

      const topFlags = (scan.risk_features || []).slice(0, 4)
      if (topFlags.length > 0) {
        const flagsWrap = el('div', 'zr-flags')
        for (const flag of topFlags) {
          flagsWrap.appendChild(el('div', 'zr-flag', flag.description))
        }
        body.appendChild(flagsWrap)
      }

      const reportBtn = el('button', 'zr-btn', 'Report Threat (1-Click)')
      reportBtn.type = 'button'
      reportBtn.addEventListener('click', () => {
        reportBtn.disabled = true
        reportBtn.textContent = 'Submitting report...'
        chrome.runtime.sendMessage(
          {
            type: 'SUBMIT_REPORT',
            channel,
            content: rawContent,
          },
          (response) => {
            if (!response?.ok) {
              reportBtn.disabled = false
              reportBtn.textContent = 'Report Threat (1-Click)'
              body.appendChild(
                el('div', 'zr-alert', response?.error || 'Failed to save report.'),
              )
              return
            }
            const reportId = response.data?.id
            reportBtn.textContent = `Reported (#${reportId}) — Open in Portal`
            reportBtn.className = 'zr-btn zr-btn-secondary'
            reportBtn.disabled = false
            reportBtn.onclick = () => {
              chrome.runtime.sendMessage({ type: 'OPEN_PORTAL', path: '/my-reports' })
            }
          },
        )
      })
      body.appendChild(reportBtn)
    }

    card.appendChild(body)
    root.appendChild(card)
  }

  chrome.runtime.onMessage.addListener((message) => {
    if (message?.type === 'ZERORISK_OVERLAY_UPDATE') {
      renderOverlay(message)
    }
  })

  if (currentPayload) {
    renderOverlay(currentPayload)
  }
})()
