import { useEffect, useState } from 'react'
import {
  AlertTriangle,
  ArrowRight,
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  Download,
  ExternalLink,
  Flag,
  Flame,
  Link2,
  Mail,
  MessageSquare,
  QrCode,
  ShieldCheck,
  X,
} from 'lucide-react'
import { Link, useNavigate } from 'react-router-dom'

const STATUS_BADGE_CLASSES = {
  Submitted: 'border-slate-700/80 bg-slate-900/70 text-zinc-300',
  'Auto-scored': 'border-cyan-500/30 bg-cyan-500/15 text-cyan-300',
  'Under Review': 'border-amber-500/30 bg-amber-500/10 text-amber-300',
  Confirmed: 'border-red-500/30 bg-red-500/10 text-red-300',
  'False Positive': 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300',
}

const CHANNEL_META = {
  url: { label: 'URL', icon: Link2 },
  sms: { label: 'SMS', icon: MessageSquare },
  email: { label: 'Email', icon: Mail },
  image: { label: 'Image / QR', icon: QrCode },
}

const TRACE_STATUS_STYLES = {
  ok: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300',
  blocked_private_ip: 'border-red-500/30 bg-red-500/10 text-red-300',
  max_hops_reached: 'border-amber-500/30 bg-amber-500/10 text-amber-300',
  timeout: 'border-amber-500/30 bg-amber-500/10 text-amber-300',
  unreachable: 'border-slate-700/80 bg-slate-900/70 text-zinc-300',
}

const LAYER3_FEATURE_META = {
  threat_feed_match: {
    label: 'Threat Feed Match',
    layer: 'L3 Feed',
    tone: 'border-red-500/30 bg-red-500/10 text-red-300',
  },
  rotating_mirror_pattern: {
    label: 'Rotating Mirror Domain',
    layer: 'L3 Intel',
    tone: 'border-amber-500/30 bg-amber-500/10 text-amber-300',
  },
  ct_new_certificate: {
    label: 'Fresh TLS Certificate',
    layer: 'L3 CT',
    tone: 'border-amber-500/30 bg-amber-500/10 text-amber-300',
  },
  ct_established_certificate: {
    label: 'Established TLS Certificate',
    layer: 'L3 CT',
    tone: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300',
  },
  domain_age_established: {
    label: 'Established Domain Age',
    layer: 'WHOIS',
    tone: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300',
  },
  newly_registered_domain: {
    label: 'Newly Registered Domain',
    layer: 'WHOIS',
    tone: 'border-red-500/30 bg-red-500/10 text-red-300',
  },
  whois_unavailable_suspicious_tld: {
    label: 'Unverified Suspicious TLD',
    layer: 'WHOIS',
    tone: 'border-amber-500/30 bg-amber-500/10 text-amber-300',
  },
  cross_domain_password_form: {
    label: 'Cross-Domain Password Form',
    layer: 'L3 DOM',
    tone: 'border-red-500/30 bg-red-500/10 text-red-300',
  },
  hidden_prompt_injection: {
    label: 'Hidden Prompt Injection',
    layer: 'L3 DOM',
    tone: 'border-red-500/30 bg-red-500/10 text-red-300',
  },
  suspicious_hidden_iframes: {
    label: 'Hidden Cross-Origin Iframes',
    layer: 'L3 DOM',
    tone: 'border-amber-500/30 bg-amber-500/10 text-amber-300',
  },
  context_menu_or_paste_blocked: {
    label: 'Clipboard / Context Blocked',
    layer: 'L3 DOM',
    tone: 'border-amber-500/30 bg-amber-500/10 text-amber-300',
  },
  incomplete_verification: {
    label: 'Incomplete Check',
    layer: 'Status',
    tone: 'border-amber-500/30 bg-amber-500/10 text-amber-300',
  },
}

const INTEL_SIGNAL_NAMES = new Set([
  'threat_feed_match',
  'ct_new_certificate',
  'ct_established_certificate',
  'rotating_mirror_pattern',
  'cross_domain_password_form',
  'hidden_prompt_injection',
  'suspicious_hidden_iframes',
  'context_menu_or_paste_blocked',
])

function defangText(raw) {
  return String(raw || '')
    .replace(/https:\/\//gi, 'hxxps://')
    .replace(/http:\/\//gi, 'hxxp://')
    .replace(/([a-z0-9-])\.([a-z]{2,})/gi, '$1[.]$2')
}

function formatHopDisplay(rawUrl) {
  try {
    const parsed = new URL(rawUrl)
    const path = parsed.pathname === '/' ? '' : parsed.pathname
    const combined = `${parsed.hostname}${path}`
    return combined.length > 34 ? `${combined.slice(0, 32)}...` : combined
  } catch {
    const str = String(rawUrl || '')
    return str.length > 34 ? `${str.slice(0, 32)}...` : str
  }
}

function getHttpStatusStyle(code) {
  const num = Number(code)
  if (num >= 200 && num < 300) {
    return 'border-emerald-500/35 bg-emerald-500/15 text-emerald-300'
  }
  if (num >= 300 && num < 400) {
    return 'border-amber-500/35 bg-amber-500/15 text-amber-300'
  }
  return 'border-red-500/35 bg-red-500/15 text-red-300'
}

function parseImageSummary(content) {
  const raw = String(content || '')
  const match = raw.match(/^\[Image\/QR Scan - ([^\]]+)\]\s*(.*)$/s)
  if (!match) return null
  const imageType = match[1].trim()
  const rest = match[2].trim()
  const [textPart, linksPart] = rest.split(/\s*\|\s*Links:\s*/)
  const links = linksPart
    ? linksPart
        .split(',')
        .map((item) => item.trim())
        .filter(Boolean)
    : []
  return {
    imageType,
    extractedText: (textPart || '').trim(),
    links,
  }
}

function extractHttpUrls(report, imageSummary) {
  const found = []
  const push = (candidate) => {
    const cleaned = String(candidate || '').trim().replace(/[),.;]+$/, '')
    if (/^https?:\/\//i.test(cleaned) && !found.includes(cleaned)) {
      found.push(cleaned)
    }
  }
  if (imageSummary?.links) {
    for (const link of imageSummary.links) push(link)
  }
  if (report?.url_intel?.original_url) push(report.url_intel.original_url)
  const matches = String(report?.content || '').match(/https?:\/\/[^\s,|"'<>]+/gi) || []
  for (const m of matches) push(m)
  return found
}

function getRiskBand(score) {
  if (score >= 70) {
    return {
      label: 'HIGH RISK',
      summary: 'Multiple risk drivers indicate probable phishing or scam intent.',
      textColor: 'text-red-400',
      stroke: '#f87171',
      dot: 'bg-red-400',
      pillClass: 'border-red-500/35 bg-red-500/15 text-red-300',
    }
  }
  if (score >= 30) {
    return {
      label: 'MEDIUM RISK',
      summary: 'Suspicious indicators detected — verify independently before acting.',
      textColor: 'text-amber-400',
      stroke: '#fbbf24',
      dot: 'bg-amber-400',
      pillClass: 'border-amber-500/35 bg-amber-500/15 text-amber-300',
    }
  }
  return {
    label: 'LOW RISK',
    summary: 'No strong malicious signals found across active detection layers.',
    textColor: 'text-emerald-400',
    stroke: '#34d399',
    dot: 'bg-emerald-400',
    pillClass: 'border-emerald-500/35 bg-emerald-500/15 text-emerald-300',
  }
}

function formatDateTime(value) {
  if (!value) return 'N/A'
  const dt = new Date(value)
  if (Number.isNaN(dt.getTime())) return String(value)
  return dt.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  })
}

function detectHighestLayer(features) {
  const names = new Set((features || []).map((f) => f.feature_name))
  if ([...names].some((name) => INTEL_SIGNAL_NAMES.has(name))) {
    return 'Layer 3 Threat Intel'
  }
  if (names.has('ai_semantic_verdict')) {
    return 'Layer 2 Gemini AI'
  }
  return 'Layer 1 Local ML'
}

export default function RiskCard({ report, onClose, onDeepScanUrl = null }) {
  const navigate = useNavigate()
  const [expandedKeys, setExpandedKeys] = useState({})
  const [ringProgress, setRingProgress] = useState(0)
  const [copiedSummary, setCopiedSummary] = useState(false)
  const [copiedHopKey, setCopiedHopKey] = useState(null)

  const numericScore = Math.max(0, Math.min(100, Math.round(Number(report?.risk_score ?? 0))))
  const reportKey = report?.id ?? null

  useEffect(() => {
    if (reportKey === null) return undefined
    let rafReset = null
    let rafTarget = null
    rafReset = window.requestAnimationFrame(() => {
      setRingProgress(0)
      rafTarget = window.requestAnimationFrame(() => {
        setRingProgress(numericScore)
      })
    })
    return () => {
      if (rafReset !== null) window.cancelAnimationFrame(rafReset)
      if (rafTarget !== null) window.cancelAnimationFrame(rafTarget)
    }
  }, [reportKey, numericScore])

  if (!report) return null

  const verificationStatus = report.verification_status || 'complete'
  const failedChecks = Array.isArray(report.failed_checks) ? report.failed_checks : []
  const isIncomplete =
    verificationStatus === 'partial' || verificationStatus === 'degraded'
  const rawBand = getRiskBand(numericScore)
  const band =
    isIncomplete && numericScore < 40
      ? {
          label: 'INCOMPLETE CHECK',
          summary:
            "Couldn't fully verify this submission because one or more checks failed or timed out.",
          textColor: 'text-amber-400',
          stroke: '#f59e0b',
          dot: 'bg-amber-400',
          pillClass: 'border-amber-500/35 bg-amber-500/15 text-amber-300',
        }
      : rawBand
  const channelInfo = CHANNEL_META[report.channel] || CHANNEL_META.url
  const ChannelIcon = channelInfo.icon

  const features = report.risk_features || []
  const maxAbsImpact = Math.max(
    0.5,
    ...features.map((f) => Math.abs(Number(f.impact_score || 0))),
  )

  const whois = report.whois
  const whoisUnavailable =
    !whois ||
    whois.status === 'WHOIS Unavailable / Privacy Protected' ||
    whois.domain_age_days === null ||
    whois.domain_age_days === undefined

  const urlIntel = report.url_intel || null
  const hasUrlIntelFeatures = features.some((f) => String(f.feature_name || '').startsWith('url_'))
  const showUrlIntelPanel = Boolean(urlIntel || hasUrlIntelFeatures)
  const imageSummary = report.channel === 'image' ? parseImageSummary(report.content) : null
  const imageHttpUrls =
    report.channel === 'image' ? extractHttpUrls(report, imageSummary) : []
  const intelSignals = features.filter((f) => INTEL_SIGNAL_NAMES.has(f.feature_name))

  const radius = 38
  const circumference = 2 * Math.PI * radius
  const dashOffset = circumference * (1 - ringProgress / 100)

  const wave = report.wave_cluster
  const isActiveWave = Boolean(wave?.is_active_wave || (wave?.match_count ?? 0) >= 2)
  const highestLayer = detectHighestLayer(features)

  const toggleFlag = (key) => {
    setExpandedKeys((prev) => ({ ...prev, [key]: !prev[key] }))
  }

  const handleCopyDefanged = async () => {
    const safeTarget = defangText(report.content)
    const payload =
      report.channel === 'url'
        ? safeTarget
        : `ZeroRisk Report #${report.id} [${band.label} ${numericScore}/100]: ${safeTarget}`
    try {
      await navigator.clipboard.writeText(payload)
      setCopiedSummary(true)
      window.setTimeout(() => setCopiedSummary(false), 2000)
    } catch {
      // Clipboard may be restricted in non-HTTPS environments.
    }
  }

  const handleCopyHop = async (hopUrl, key) => {
    try {
      await navigator.clipboard.writeText(defangText(hopUrl))
      setCopiedHopKey(key)
      window.setTimeout(() => {
        setCopiedHopKey((curr) => (curr === key ? null : curr))
      }, 1800)
    } catch {
      // Clipboard may be restricted in non-HTTPS environments.
    }
  }

  const handleExportJson = () => {
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const anchor = document.createElement('a')
    anchor.href = url
    anchor.download = `zerorisk-report-${report.id}.json`
    document.body.appendChild(anchor)
    anchor.click()
    anchor.remove()
    URL.revokeObjectURL(url)
  }

  return (
    <div
      data-testid="risk-card"
      className="overflow-hidden rounded-2xl border border-slate-700/50 bg-[#12161F]/45 shadow-[0_8px_32px_rgba(0,0,0,0.45)] backdrop-blur-sm"
    >
      {/* Header Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/80 px-5 py-3.5">
        <div className="flex flex-wrap items-center gap-2.5">
          <span className={`h-2 w-2 rounded-full ${band.dot}`} aria-hidden="true" />
          <h2 className="text-sm font-semibold text-white">Live Threat Analysis Report</h2>
          <span className="rounded-md border border-slate-700/70 bg-[#0B0E14]/75 px-2 py-0.5 font-mono text-[11px] tabular-nums text-zinc-300">
            Report #{report.id}
          </span>
        </div>

        <div className="flex items-center gap-2">
          <span
            className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-medium ${
              STATUS_BADGE_CLASSES[report.status] || STATUS_BADGE_CLASSES.Submitted
            }`}
          >
            {report.status}
          </span>
          {onClose && (
            <button
              type="button"
              onClick={onClose}
              aria-label="Close report detail"
              className="rounded-md border border-slate-700/70 bg-[#0B0E14]/70 p-1 text-zinc-400 transition-colors hover:border-slate-500 hover:text-zinc-100"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          )}
        </div>
      </div>

      {/* Top Summary Grid (2 sub-cards) */}
      <div className="grid gap-3.5 p-5 sm:grid-cols-2">
        {/* Left Sub-Card: Radial Ring Gauge */}
        <div className="flex items-center gap-4 rounded-xl border border-slate-800/80 bg-[#0B0E14]/55 p-4">
          <div className="relative h-24 w-24 shrink-0">
            <svg className="h-24 w-24 -rotate-90" viewBox="0 0 96 96" aria-hidden="true">
              <circle
                cx="48"
                cy="48"
                r={radius}
                fill="none"
                stroke="#1e293b"
                strokeWidth="7"
              />
              <circle
                cx="48"
                cy="48"
                r={radius}
                fill="none"
                stroke={band.stroke}
                strokeWidth="7"
                strokeLinecap="round"
                strokeDasharray={circumference}
                strokeDashoffset={dashOffset}
                style={{ transition: 'stroke-dashoffset 700ms cubic-bezier(0.22, 1, 0.36, 1)' }}
              />
            </svg>
            <div className="absolute inset-0 flex flex-col items-center justify-center font-mono tabular-nums">
              <span
                data-testid="risk-score-value"
                className={`text-2xl font-semibold leading-none ${band.textColor}`}
              >
                {numericScore}
              </span>
              <span className="mt-0.5 text-[10px] text-zinc-500">/ 100</span>
            </div>
          </div>

          <div className="min-w-0">
            <span
              data-testid="risk-band-label"
              className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[10px] font-semibold tracking-wider ${band.pillClass}`}
            >
              {band.label}
            </span>
            <p className="mt-2 text-xs leading-relaxed text-zinc-400">{band.summary}</p>
          </div>
        </div>

        {/* Right Sub-Card: Wave Cluster / Channel Metadata */}
        <div className="flex flex-col justify-between gap-3 rounded-xl border border-slate-800/80 bg-[#0B0E14]/55 p-4">
          <div className="flex flex-wrap items-center gap-2">
            {isActiveWave ? (
              <span className="inline-flex items-center gap-1.5 rounded-full border border-amber-500/40 bg-amber-500/15 px-2.5 py-1 text-[11px] font-semibold text-amber-200">
                <Flame className="h-3.5 w-3.5 text-amber-400" />
                {wave.label || `Active Scam Wave — Seen ${wave.match_count} Times`}
              </span>
            ) : (
              <span className="inline-flex items-center gap-1.5 rounded-full border border-cyan-500/30 bg-cyan-500/10 px-2.5 py-1 text-[11px] font-medium text-cyan-300">
                <ShieldCheck className="h-3.5 w-3.5" />
                Single-Incident Signal · {highestLayer}
              </span>
            )}
          </div>

          <dl className="space-y-1.5 text-xs">
            <div className="flex items-center justify-between gap-2">
              <dt className="text-zinc-500">Channel</dt>
              <dd className="inline-flex items-center gap-1.5 font-mono text-zinc-200">
                <ChannelIcon className="h-3.5 w-3.5 text-cyan-400" />
                {channelInfo.label}
              </dd>
            </div>
            <div className="flex items-center justify-between gap-2">
              <dt className="text-zinc-500">Analyzed</dt>
              <dd className="font-mono tabular-nums text-zinc-300">
                {formatDateTime(report.created_at)}
              </dd>
            </div>
            {isActiveWave && wave?.indicator && (
              <div className="flex items-center justify-between gap-2">
                <dt className="text-zinc-500">Cluster Key</dt>
                <dd className="max-w-[190px] truncate font-mono text-amber-300" title={wave.indicator}>
                  {wave.indicator}
                </dd>
              </div>
            )}
          </dl>
        </div>
      </div>

      {/* Analyzed Payload / Image QR Summary */}
      {isIncomplete && (
        <div
          data-testid="incomplete-check-banner"
          className="mx-5 mb-4 flex items-start gap-2.5 rounded-xl border border-amber-500/35 bg-amber-500/10 px-3.5 py-2.5 text-xs text-amber-200"
        >
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
          <div>
            <p className="font-semibold">
              {numericScore < 40
                ? "Incomplete Check — Couldn't fully verify"
                : 'Partial verification note'}
            </p>
            <p className="mt-0.5 text-[11px] text-amber-200/90">
              Unavailable check(s):{' '}
              <span className="font-mono">
                {failedChecks.length > 0 ? failedChecks.join(', ') : verificationStatus}
              </span>
              . Treat low scores cautiously until every layer completes.
            </p>
          </div>
        </div>
      )}

      <div className="border-t border-slate-800/80 px-5 py-4">
        <p className="mb-1.5 text-[11px] font-medium uppercase tracking-wider text-zinc-400">
          {report.channel === 'image' ? 'Image / QR Extracted Payload' : 'Analyzed Payload'}
        </p>
        <div className="max-h-32 overflow-y-auto rounded-lg border border-slate-800/80 bg-[#0B0E14]/65 px-3 py-2.5 font-mono text-xs leading-relaxed text-zinc-100">
          {imageSummary ? (
            <div className="space-y-2">
              <span className="inline-block rounded border border-cyan-500/30 bg-cyan-500/10 px-1.5 py-0.5 text-[10px] uppercase text-cyan-300">
                {imageSummary.imageType.replaceAll('_', ' ')}
              </span>
              <p className="break-words text-zinc-100">
                {imageSummary.extractedText || report.content}
              </p>
              {imageSummary.links.length > 0 && (
                <div className="flex flex-wrap gap-1.5 border-t border-slate-800/80 pt-2">
                  {imageSummary.links.map((link) => (
                    <code
                      key={link}
                      className="break-all rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 text-[11px] text-amber-300"
                    >
                      {link}
                    </code>
                  ))}
                </div>
              )}
            </div>
          ) : (
            <p className="break-words whitespace-pre-wrap">{report.content}</p>
          )}
        </div>

        {report.channel === 'image' && imageHttpUrls.length > 0 && onDeepScanUrl && (
          <div className="mt-2.5 flex flex-wrap items-center gap-2">
            {imageHttpUrls.slice(0, 2).map((extractedUrl) => (
              <button
                key={extractedUrl}
                type="button"
                onClick={() => onDeepScanUrl(extractedUrl)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/35 bg-cyan-500/10 px-2.5 py-1 text-[11px] font-medium text-cyan-300 transition-colors hover:bg-cyan-500/20"
              >
                <Link2 className="h-3 w-3" />
                <span>Pivot URL to URL Tab:</span>
                <span className="max-w-[180px] truncate font-mono">{extractedUrl}</span>
              </button>
            ))}
          </div>
        )}
      </div>

      {/* Visual Redirect Hop Chain */}
      {showUrlIntelPanel && (
        <section data-testid="url-intel-panel" className="border-t border-slate-800/80 px-5 py-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-zinc-300">
              Redirect Chain &amp; Spoofing
            </h3>
            <div className="flex flex-wrap items-center gap-1.5">
              {urlIntel?.is_shortener && (
                <span className="rounded-md border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-[11px] font-medium text-amber-300">
                  Shortener
                </span>
              )}
              {urlIntel?.trace_status && (
                <span
                  className={`rounded-md border px-2 py-0.5 font-mono text-[11px] ${
                    TRACE_STATUS_STYLES[urlIntel.trace_status] || TRACE_STATUS_STYLES.unreachable
                  }`}
                >
                  {urlIntel.trace_status}
                </span>
              )}
            </div>
          </div>

          {urlIntel && (
            <div className="mt-3 space-y-2.5">
              {urlIntel.hop_chain && urlIntel.hop_chain.length > 0 ? (
                <div className="flex flex-wrap items-center gap-2">
                  {urlIntel.hop_chain.map((hop, idx) => {
                    const hopKey = `${hop.url}-${idx}`
                    const isCopied = copiedHopKey === hopKey
                    return (
                      <div key={hopKey} className="inline-flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => handleCopyHop(hop.url, hopKey)}
                          title={`Click to copy defanged: ${defangText(hop.url)}`}
                          className="inline-flex max-w-[260px] items-center gap-2 rounded-lg border border-slate-700/70 bg-[#0B0E14]/65 px-2.5 py-1.5 font-mono text-[11px] text-zinc-200 transition-colors hover:border-cyan-400/60"
                        >
                          <span className="truncate">
                            {isCopied ? 'Copied' : formatHopDisplay(hop.url)}
                          </span>
                          <span
                            className={`shrink-0 rounded border px-1.5 py-0.5 text-[10px] font-semibold tabular-nums ${getHttpStatusStyle(
                              hop.status_code,
                            )}`}
                          >
                            {hop.status_code}
                          </span>
                        </button>
                        {(idx < urlIntel.hop_chain.length - 1 ||
                          (urlIntel.final_url && urlIntel.final_url !== hop.url)) && (
                          <ArrowRight className="h-3.5 w-3.5 shrink-0 text-zinc-500" />
                        )}
                      </div>
                    )
                  })}
                  {urlIntel.final_url &&
                    urlIntel.final_url !==
                      urlIntel.hop_chain[urlIntel.hop_chain.length - 1]?.url && (
                      <button
                        type="button"
                        onClick={() => handleCopyHop(urlIntel.final_url, 'final-hop')}
                        title={`Click to copy defanged: ${defangText(urlIntel.final_url)}`}
                        className="inline-flex max-w-[260px] items-center gap-2 rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-2.5 py-1.5 font-mono text-[11px] text-cyan-200 transition-colors hover:border-cyan-400"
                      >
                        <span className="truncate">
                          {copiedHopKey === 'final-hop'
                            ? 'Copied'
                            : formatHopDisplay(urlIntel.final_url)}
                        </span>
                        <span className="shrink-0 text-[10px] uppercase text-cyan-300">Final</span>
                      </button>
                    )}
                </div>
              ) : urlIntel.trace_status === 'blocked_private_ip' ? (
                <div className="rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 font-mono text-xs text-red-300">
                  SSRF guard blocked private/local target: {urlIntel.final_url}
                </div>
              ) : (
                <p className="rounded-lg border border-slate-800/80 bg-[#0B0E14]/55 px-3 py-2 font-mono text-xs text-zinc-300">
                  Direct destination (0 redirects) — {urlIntel.original_url}
                </p>
              )}

              {/* Spoofing Warning Pills */}
              {(urlIntel.has_punycode ||
                urlIntel.has_mixed_script ||
                (urlIntel.lookalike_brands && urlIntel.lookalike_brands.length > 0)) && (
                <div className="flex flex-wrap gap-2">
                  {(urlIntel.has_punycode || urlIntel.has_mixed_script) && (
                    <span className="inline-flex items-center gap-1.5 rounded-full border border-amber-500/35 bg-amber-500/10 px-2.5 py-1 text-[11px] font-medium text-amber-200">
                      <AlertTriangle className="h-3.5 w-3.5 text-amber-400" />
                      Punycode decoded:{' '}
                      <code className="text-amber-300">
                        {urlIntel.decoded_domain || urlIntel.final_url}
                      </code>
                      {urlIntel.has_mixed_script ? ' (mixed script)' : ''}
                    </span>
                  )}
                  {urlIntel.lookalike_brands && urlIntel.lookalike_brands.length > 0 && (
                    <span className="inline-flex items-center gap-1.5 rounded-full border border-red-500/35 bg-red-500/10 px-2.5 py-1 text-[11px] font-medium text-red-200">
                      <AlertTriangle className="h-3.5 w-3.5 text-red-400" />
                      Lookalike: {urlIntel.lookalike_brands.join(', ')}
                      {urlIntel.lookalike_targets?.length
                        ? ` (official: ${urlIntel.lookalike_targets.join(', ')})`
                        : ''}
                    </span>
                  )}
                </div>
              )}
            </div>
          )}
        </section>
      )}

      {/* Interactive "Why It Was Flagged" Accordion */}
      <section className="border-t border-slate-800/80 px-5 py-4">
        <div className="mb-3 flex items-center justify-between">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-zinc-300">
            Why It Was Flagged (Red Flags)
          </h3>
          <span className="font-mono text-[11px] tabular-nums text-slate-400">
            {features.length} signal{features.length === 1 ? '' : 's'}
          </span>
        </div>

        {features.length === 0 ? (
          <p className="text-xs text-zinc-500">
            No individual feature contributions were recorded for this report.
          </p>
        ) : (
          <div data-testid="risk-features-list" className="space-y-2">
            {features.map((feature, idx) => {
              const rowKey = feature.id ?? `${feature.feature_name}-${idx}`
              const isExpanded = Boolean(expandedKeys[rowKey])
              const impact = Number(feature.impact_score || 0)
              const isRiskDriver = impact > 0
              const widthPct = Math.max(6, Math.round((Math.abs(impact) / maxAbsImpact) * 100))
              const meta = LAYER3_FEATURE_META[feature.feature_name]
              const formattedImpact =
                impact >= 0 ? `+${impact.toFixed(2)}` : impact.toFixed(2)

              return (
                <div
                  key={rowKey}
                  className="overflow-hidden rounded-lg border border-slate-800/80 bg-[#0B0E14]/55 transition-colors hover:border-slate-600/80"
                >
                  <button
                    type="button"
                    onClick={() => toggleFlag(rowKey)}
                    aria-expanded={isExpanded}
                    className="flex w-full items-center gap-3 px-3.5 py-2.5 text-left"
                  >
                    <Flag
                      className={`h-3.5 w-3.5 shrink-0 ${
                        isRiskDriver ? 'text-red-400' : 'text-emerald-400'
                      }`}
                    />
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-xs font-medium text-zinc-100">
                          {feature.feature_name}
                        </span>
                        {meta && (
                          <span
                            className={`rounded border px-1.5 py-0.5 font-mono text-[10px] ${meta.tone}`}
                          >
                            {meta.layer}
                          </span>
                        )}
                      </div>
                      <p className="mt-0.5 truncate text-[11px] text-zinc-400">
                        {feature.description}
                      </p>
                    </div>

                    <span
                      className={`shrink-0 font-mono text-xs font-semibold tabular-nums ${
                        isRiskDriver ? 'text-red-400' : 'text-emerald-400'
                      }`}
                    >
                      {formattedImpact}
                    </span>
                    {isExpanded ? (
                      <ChevronUp className="h-4 w-4 shrink-0 text-zinc-500" />
                    ) : (
                      <ChevronDown className="h-4 w-4 shrink-0 text-zinc-500" />
                    )}
                  </button>

                  {isExpanded && (
                    <div className="space-y-2.5 border-t border-slate-800/80 px-3.5 py-3 text-xs">
                      <div className="flex flex-wrap items-baseline justify-between gap-2">
                        <span className="text-[11px] uppercase tracking-wider text-zinc-500">
                          Observed Value
                        </span>
                        <code className="max-w-full break-all rounded border border-slate-700/70 bg-[#12161F]/80 px-2 py-0.5 text-[11px] text-cyan-200">
                          {feature.feature_value}
                        </code>
                      </div>

                      <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-800/80">
                        <div
                          className={`h-full rounded-full ${
                            isRiskDriver ? 'bg-red-500' : 'bg-emerald-500'
                          }`}
                          style={{ width: `${widthPct}%` }}
                        />
                      </div>

                      <p className="leading-relaxed text-zinc-300">{feature.description}</p>
                    </div>
                  )}
                </div>
              )
            })}
          </div>
        )}
      </section>

      {/* Infrastructure & Intelligence (2-Column Real Fields Only) */}
      {(report.channel === 'url' || intelSignals.length > 0) && (
        <section
          data-testid="whois-panel"
          className="border-t border-slate-800/80 px-5 py-4"
        >
          <div className="mb-3 flex items-center justify-between">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-zinc-300">
              Infrastructure &amp; Intelligence
            </h3>
            {whois && (
              <span className="font-mono text-[11px] text-slate-400">
                {whois.cached ? 'WHOIS Cached' : 'WHOIS Live'}
              </span>
            )}
          </div>

          <dl className="grid grid-cols-1 gap-x-6 gap-y-2.5 text-xs sm:grid-cols-2">
            {report.channel === 'url' && (
              <>
                <div className="flex justify-between gap-3 border-t border-slate-800/80 pt-2">
                  <dt className="text-zinc-500">WHOIS Status</dt>
                  <dd
                    className={`text-right font-mono ${
                      whoisUnavailable ? 'text-amber-300' : 'text-emerald-300'
                    }`}
                  >
                    {whois?.status || 'WHOIS Unavailable / Privacy Protected'}
                  </dd>
                </div>

                <div className="flex justify-between gap-3 border-t border-slate-800/80 pt-2">
                  <dt className="text-zinc-500">Domain Age</dt>
                  <dd
                    className={`font-mono font-medium tabular-nums ${
                      whoisUnavailable
                        ? 'text-zinc-400'
                        : whois.domain_age_days < 30
                          ? 'text-red-400'
                          : 'text-emerald-400'
                    }`}
                  >
                    {whoisUnavailable ? 'Unavailable' : `${whois.domain_age_days} days`}
                  </dd>
                </div>

                <div className="flex justify-between gap-3 border-t border-slate-800/80 pt-2">
                  <dt className="text-zinc-500">Registrar</dt>
                  <dd className="truncate text-right text-zinc-300" title={whois?.registrar || ''}>
                    {whois?.registrar || 'Unavailable'}
                  </dd>
                </div>

                <div className="flex justify-between gap-3 border-t border-slate-800/80 pt-2">
                  <dt className="text-zinc-500">Creation Date</dt>
                  <dd className="font-mono tabular-nums text-zinc-300">
                    {whois?.creation_date
                      ? new Date(whois.creation_date).toLocaleDateString()
                      : 'Unavailable'}
                  </dd>
                </div>
              </>
            )}

            {urlIntel?.final_url && (
              <div className="flex justify-between gap-3 border-t border-slate-800/80 pt-2 sm:col-span-2">
                <dt className="shrink-0 text-zinc-500">Final URL</dt>
                <dd
                  className="truncate text-right font-mono text-zinc-200"
                  title={urlIntel.final_url}
                >
                  {urlIntel.final_url}
                </dd>
              </div>
            )}

            {urlIntel?.lookalike_brands && urlIntel.lookalike_brands.length > 0 && (
              <div className="flex justify-between gap-3 border-t border-slate-800/80 pt-2 sm:col-span-2">
                <dt className="text-zinc-500">Lookalike Brand(s)</dt>
                <dd className="text-right font-mono text-red-300">
                  {urlIntel.lookalike_brands.join(', ')}
                </dd>
              </div>
            )}

            {intelSignals.map((sig, idx) => {
              const meta = LAYER3_FEATURE_META[sig.feature_name]
              return (
                <div
                  key={sig.id ?? `${sig.feature_name}-${idx}`}
                  className="flex justify-between gap-3 border-t border-slate-800/80 pt-2"
                >
                  <dt className="text-zinc-500">{meta?.label || sig.feature_name}</dt>
                  <dd
                    className="max-w-[180px] truncate text-right font-mono text-zinc-200"
                    title={sig.feature_value}
                  >
                    {sig.feature_value}
                  </dd>
                </div>
              )
            })}
          </dl>
        </section>
      )}

      {/* Analyst Review Audit Trail */}
      {report.review_logs && report.review_logs.length > 0 && (
        <section className="border-t border-slate-800/80 px-5 py-4">
          <h3 className="mb-3 text-xs font-semibold uppercase tracking-wider text-zinc-300">
            Review Audit Log
          </h3>
          <ol className="space-y-3 border-l border-slate-700/70 pl-4">
            {report.review_logs.map((log) => (
              <li key={log.id} className="relative text-xs">
                <span className="absolute -left-[21px] top-1.5 h-2 w-2 rounded-full border border-cyan-400/60 bg-[#0B0E14]" />
                <div className="flex flex-wrap items-baseline justify-between gap-2">
                  <span className="font-medium text-zinc-100">
                    {log.previous_status} &rarr; {log.new_status}
                  </span>
                  <span className="font-mono text-[11px] tabular-nums text-zinc-500">
                    {formatDateTime(log.reviewed_at)}
                  </span>
                </div>
                {log.notes && <p className="mt-1 text-zinc-400">{log.notes}</p>}
              </li>
            ))}
          </ol>
        </section>
      )}

      {/* Evidence Footer Bar */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-800/80 bg-[#0B0E14]/45 px-5 py-3">
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={handleCopyDefanged}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700/80 bg-[#12161F]/80 px-3 py-1.5 text-xs font-medium text-zinc-200 transition-colors hover:border-cyan-400/60 hover:text-cyan-200"
          >
            {copiedSummary ? (
              <>
                <Check className="h-3.5 w-3.5 text-emerald-400" />
                <span className="text-emerald-300">Copied</span>
              </>
            ) : (
              <>
                <Copy className="h-3.5 w-3.5" />
                <span>Copy Defanged</span>
              </>
            )}
          </button>

          <button
            type="button"
            onClick={handleExportJson}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700/80 bg-[#12161F]/80 px-3 py-1.5 text-xs font-medium text-zinc-200 transition-colors hover:border-slate-500"
          >
            <Download className="h-3.5 w-3.5" />
            <span>Export Evidence JSON</span>
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-3 text-xs">
          <button
            type="button"
            onClick={() => navigate('/my-reports')}
            className="inline-flex items-center gap-1 font-medium text-zinc-300 transition-colors hover:text-cyan-300"
          >
            <span>Open in My Reports</span>
            <ExternalLink className="h-3 w-3" />
          </button>
          <Link
            to="/feed"
            className="text-zinc-400 underline-offset-2 transition-colors hover:text-cyan-300 hover:underline"
          >
            View Community Feed
          </Link>
        </div>
      </div>
    </div>
  )
}
