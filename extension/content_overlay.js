(() => {
  if (window.__zeroriskOverlayInstalled) {
    return
  }
  window.__zeroriskOverlayInstalled = true

  const HOST_ID = 'zerorisk-shield-host'
  const SVG_NS = 'http://www.w3.org/2000/svg'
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
        @keyframes zr-pulse {
          0%, 100% { opacity: 0.4; transform: scale(0.9); }
          50% { opacity: 1; transform: scale(1.1); }
        }
        .zr-card {
          width: 344px;
          max-width: calc(100vw - 32px);
          background: rgba(11, 14, 20, 0.90);
          backdrop-filter: blur(12px);
          -webkit-backdrop-filter: blur(12px);
          color: #f4f4f5;
          border: 1px solid rgba(51, 65, 85, 0.65);
          border-radius: 14px;
          box-shadow: 0 16px 40px rgba(0, 0, 0, 0.6);
          font-family: "IBM Plex Sans", ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
          font-size: 12px;
          line-height: 1.45;
          overflow: hidden;
        }
        .zr-header {
          display: flex;
          align-items: center;
          justify-content: space-between;
          padding: 10px 13px;
          background: rgba(7, 10, 16, 0.85);
          border-bottom: 1px solid rgba(30, 41, 59, 0.85);
        }
        .zr-brand {
          display: flex;
          align-items: center;
          gap: 7px;
          font-weight: 700;
          font-size: 13px;
          letter-spacing: -0.02em;
          line-height: 1;
        }
        .zr-shield {
          flex-shrink: 0;
          filter: drop-shadow(0 0 6px rgba(34, 211, 238, 0.45));
        }
        .zr-zero { color: #22d3ee; }
        .zr-risk { color: #ffffff; }
        .zr-close {
          background: rgba(15, 23, 42, 0.7);
          border: 1px solid rgba(51, 65, 85, 0.75);
          color: #94a3b8;
          border-radius: 6px;
          width: 24px;
          height: 24px;
          cursor: pointer;
          font-size: 15px;
          line-height: 1;
          display: inline-flex;
          align-items: center;
          justify-content: center;
          transition: border-color 0.15s ease, color 0.15s ease;
        }
        .zr-close:hover { color: #f4f4f5; border-color: rgba(100, 116, 139, 0.9); }
        .zr-body { padding: 12px 13px 13px; display: flex; flex-direction: column; gap: 9px; }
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
          font-weight: 600;
          text-transform: uppercase;
          letter-spacing: 0.04em;
          border: 1px solid rgba(34, 211, 238, 0.35);
          background: rgba(6, 182, 212, 0.12);
          color: #67e8f9;
        }
        .zr-preview {
          background: rgba(7, 10, 16, 0.6);
          border: 1px solid rgba(30, 41, 59, 0.85);
          border-radius: 8px;
          padding: 7px 9px;
          font-family: "IBM Plex Mono", ui-monospace, SFMono-Regular, Menlo, monospace;
          font-size: 11px;
          color: #cbd5e1;
          word-break: break-all;
          max-height: 54px;
          overflow: hidden;
        }
        .zr-loader {
          display: flex;
          align-items: center;
          gap: 8px;
          padding: 9px 10px;
          border-radius: 8px;
          background: rgba(7, 10, 16, 0.55);
          border: 1px solid rgba(30, 41, 59, 0.85);
          color: #94a3b8;
          font-size: 11px;
        }
        .zr-pulse-dot {
          width: 8px;
          height: 8px;
          border-radius: 999px;
          background: #22d3ee;
          box-shadow: 0 0 8px rgba(34, 211, 238, 0.6);
          animation: zr-pulse 1.15s ease-in-out infinite;
          flex-shrink: 0;
        }
        .zr-score-row {
          display: flex;
          align-items: center;
          justify-content: space-between;
          background: rgba(7, 10, 16, 0.6);
          border: 1px solid rgba(30, 41, 59, 0.85);
          border-radius: 10px;
          padding: 9px 12px;
        }
        .zr-score-num {
          font-family: "IBM Plex Mono", ui-monospace, SFMono-Regular, Menlo, monospace;
          font-variant-numeric: tabular-nums;
          font-size: 22px;
          font-weight: 600;
        }
        .zr-low { color: #10b981; border-color: rgba(16, 185, 129, 0.35); background: rgba(16, 185, 129, 0.1); }
        .zr-medium { color: #f59e0b; border-color: rgba(245, 158, 11, 0.35); background: rgba(245, 158, 11, 0.1); }
        .zr-high { color: #ef4444; border-color: rgba(239, 68, 68, 0.4); background: rgba(239, 68, 68, 0.12); }
        .zr-score-row.zr-low, .zr-score-row.zr-medium, .zr-score-row.zr-high {
          background: rgba(7, 10, 16, 0.6);
        }
        .zr-alert {
          border-radius: 8px;
          padding: 7px 9px;
          font-size: 11px;
          background: rgba(245, 158, 11, 0.1);
          border: 1px solid rgba(245, 158, 11, 0.35);
          color: #fcd34d;
        }
        .zr-flags {
          display: flex;
          flex-direction: column;
          gap: 6px;
        }
        .zr-flag {
          background: rgba(7, 10, 16, 0.55);
          border: 1px solid rgba(30, 41, 59, 0.85);
          border-radius: 8px;
          padding: 7px 9px;
          font-size: 11px;
          color: #cbd5e1;
        }
        .zr-btn {
          width: 100%;
          border: 1px solid transparent;
          border-radius: 8px;
          padding: 8.5px 12px;
          font-weight: 700;
          font-size: 12px;
          font-family: inherit;
          cursor: pointer;
          background: #22d3ee;
          color: #09090b;
          transition: background-color 0.15s ease, border-color 0.15s ease, color 0.15s ease;
        }
        .zr-btn:hover:not(:disabled) { background: #67e8f9; }
        .zr-btn:disabled { opacity: 0.6; cursor: not-allowed; }
        .zr-btn-reported {
          background: rgba(16, 185, 129, 0.14);
          color: #6ee7b7;
          border-color: rgba(16, 185, 129, 0.4);
          font-weight: 600;
        }
        .zr-btn-reported:hover:not(:disabled) {
          background: rgba(16, 185, 129, 0.22);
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

  function createShieldSvg() {
    const svg = document.createElementNS(SVG_NS, 'svg')
    svg.setAttribute('class', 'zr-shield')
    svg.setAttribute('width', '20')
    svg.setAttribute('height', '20')
    svg.setAttribute('viewBox', '0 0 32 32')
    svg.setAttribute('fill', 'none')
    svg.setAttribute('aria-hidden', 'true')

    const outer = document.createElementNS(SVG_NS, 'path')
    outer.setAttribute('d', 'M16 2.5L5 7v8.2c0 6.8 4.7 12.9 11 14.3 6.3-1.4 11-7.5 11-14.3V7L16 2.5Z')
    outer.setAttribute('stroke', '#22d3ee')
    outer.setAttribute('stroke-width', '2.2')
    outer.setAttribute('stroke-linejoin', 'round')
    outer.setAttribute('fill', 'rgba(6, 182, 212, 0.12)')

    const check = document.createElementNS(SVG_NS, 'path')
    check.setAttribute('d', 'M12.2 16.2l2.6 2.6 5.2-5.4')
    check.setAttribute('stroke', '#22d3ee')
    check.setAttribute('stroke-width', '2.2')
    check.setAttribute('stroke-linecap', 'round')
    check.setAttribute('stroke-linejoin', 'round')

    svg.appendChild(outer)
    svg.appendChild(check)
    return svg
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
    brand.appendChild(createShieldSvg())
    const wordmark = el('span')
    wordmark.appendChild(el('span', 'zr-zero', 'Zero'))
    wordmark.appendChild(el('span', 'zr-risk', 'Risk'))
    brand.appendChild(wordmark)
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
      const loader = el('div', 'zr-loader')
      loader.appendChild(el('span', 'zr-pulse-dot'))
      loader.appendChild(el('span', null, 'Scanning with ZeroRisk...'))
      body.appendChild(loader)
    } else if (payload.state === 'UNAUTHENTICATED' || payload.state === 'ERROR') {
      body.appendChild(
        el('div', 'zr-alert', payload.message || 'Unable to scan right now.'),
      )
    } else if (payload.state === 'RESULT' && payload.scan) {
      const scan = payload.scan
      const score = Math.round(Number(scan.risk_score || 0))
      const vStatus = scan.verification_status || 'complete'
      const failedChecks = Array.isArray(scan.failed_checks) ? scan.failed_checks : []
      const isIncomplete = vStatus === 'partial' || vStatus === 'degraded'
      const level =
        isIncomplete && score < 40
          ? 'Incomplete Check'
          : `${scan.risk_level || (score >= 70 ? 'High' : score >= 30 ? 'Medium' : 'Low')} Risk`
      const toneClass =
        score >= 70
          ? 'zr-high'
          : score >= 30 || isIncomplete
            ? 'zr-medium'
            : 'zr-low'

      const scoreRow = el('div', `zr-score-row ${toneClass}`)
      scoreRow.appendChild(el('span', 'zr-score-num', `${score}/100`))
      scoreRow.appendChild(el('span', `zr-pill ${toneClass}`, level))
      body.appendChild(scoreRow)

      if (isIncomplete) {
        const suffix = failedChecks.length > 0 ? `: ${failedChecks.join(', ')}` : ''
        body.appendChild(
          el(
            'div',
            'zr-alert',
            score < 40
              ? `Incomplete Check — couldn't fully verify${suffix}`
              : `Partial verification note${suffix}`,
          ),
        )
      }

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

      const reportBtn = el('button', 'zr-btn', 'Report Threat')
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
              reportBtn.textContent = 'Report Threat'
              body.appendChild(
                el('div', 'zr-alert', response?.error || 'Failed to save report.'),
              )
              return
            }
            const reportId = response.data?.id
            reportBtn.textContent = `Reported (#${reportId}) — Open Portal`
            reportBtn.className = 'zr-btn zr-btn-reported'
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
