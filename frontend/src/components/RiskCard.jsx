import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Clock,
  GitBranch,
  Globe,
  Info,
  Link2,
  Mail,
  MessageSquare,
  QrCode,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react'

const STATUS_BADGE_CLASSES = {
  Submitted: 'border-slate-600 bg-slate-800 text-slate-300',
  'Auto-scored': 'border-cyan-500/30 bg-cyan-500/10 text-cyan-300',
  'Under Review': 'border-amber-500/30 bg-amber-500/10 text-amber-300',
  Confirmed: 'border-rose-500/40 bg-rose-500/15 text-rose-300',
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
  blocked_private_ip: 'border-rose-500/40 bg-rose-500/15 text-rose-300',
  max_hops_reached: 'border-amber-500/30 bg-amber-500/10 text-amber-300',
  timeout: 'border-amber-500/30 bg-amber-500/10 text-amber-300',
  unreachable: 'border-slate-600 bg-slate-800 text-slate-300',
}

const LAYER3_FEATURE_META = {
  threat_feed_match: {
    label: 'Threat Feed Match',
    badge: 'Layer 3 Threat Intel',
    badgeClass: 'border-rose-500/40 bg-rose-500/15 text-rose-200',
  },
  rotating_mirror_pattern: {
    label: 'Rotating Mirror Domain',
    badge: 'Layer 3 Threat Intel',
    badgeClass: 'border-amber-500/40 bg-amber-500/15 text-amber-200',
  },
  ct_new_certificate: {
    label: 'Fresh TLS Certificate',
    badge: 'Layer 3 CT Log',
    badgeClass: 'border-amber-500/40 bg-amber-500/15 text-amber-200',
  },
  ct_established_certificate: {
    label: 'Established TLS Certificate',
    badge: 'Layer 3 CT Log',
    badgeClass: 'border-emerald-500/35 bg-emerald-500/10 text-emerald-200',
    showInPanel: false,
  },
  domain_age_established: {
    label: 'Established Domain Age',
    badge: 'WHOIS Calibration',
    badgeClass: 'border-emerald-500/35 bg-emerald-500/10 text-emerald-200',
    showInPanel: false,
  },
  newly_registered_domain: {
    label: 'Newly Registered Domain',
    badge: 'WHOIS Calibration',
    badgeClass: 'border-rose-500/40 bg-rose-500/15 text-rose-200',
  },
  whois_unavailable_suspicious_tld: {
    label: 'Unverified Suspicious TLD',
    badge: 'WHOIS Calibration',
    badgeClass: 'border-amber-500/40 bg-amber-500/15 text-amber-200',
  },
  cross_domain_password_form: {
    label: 'Cross-Domain Password Form',
    badge: 'Layer 3 DOM Audit',
    badgeClass: 'border-rose-500/40 bg-rose-500/15 text-rose-200',
  },
  hidden_prompt_injection: {
    label: 'Hidden Prompt Injection',
    badge: 'Layer 3 DOM Audit',
    badgeClass: 'border-rose-500/40 bg-rose-500/15 text-rose-200',
  },
  suspicious_hidden_iframes: {
    label: 'Hidden Cross-Origin Iframes',
    badge: 'Layer 3 DOM Audit',
    badgeClass: 'border-amber-500/40 bg-amber-500/15 text-amber-200',
  },
  context_menu_or_paste_blocked: {
    label: 'Clipboard / Context Blocked',
    badge: 'Layer 3 DOM Audit',
    badgeClass: 'border-amber-500/40 bg-amber-500/15 text-amber-200',
  },
}

function parseImageSummary(content) {
  const raw = String(content || '')
  const match = raw.match(/^\[Image\/QR Scan - ([^\]]+)\]\s*(.*)$/s)
  if (!match) {
    return null
  }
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

function getRiskBand(score) {
  if (score >= 70) {
    return {
      label: 'High Risk',
      textColor: 'text-rose-400',
      strokeColor: '#fb7185',
      barColor: 'bg-rose-500',
      pillClass: 'border-rose-500/40 bg-rose-500/15 text-rose-300',
      Icon: ShieldAlert,
    }
  }
  if (score >= 30) {
    return {
      label: 'Medium Risk',
      textColor: 'text-amber-400',
      strokeColor: '#fbbf24',
      barColor: 'bg-amber-400',
      pillClass: 'border-amber-500/40 bg-amber-500/15 text-amber-300',
      Icon: AlertTriangle,
    }
  }
  return {
    label: 'Low Risk',
    textColor: 'text-emerald-400',
    strokeColor: '#34d399',
    barColor: 'bg-emerald-500',
    pillClass: 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300',
    Icon: ShieldCheck,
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

export default function RiskCard({ report, onClose }) {
  if (!report) return null

  const numericScore = Math.max(0, Math.min(100, Math.round(Number(report.risk_score ?? 0))))
  const band = getRiskBand(numericScore)
  const BandIcon = band.Icon
  const channelInfo = CHANNEL_META[report.channel] || CHANNEL_META.url
  const ChannelIcon = channelInfo.icon

  const radius = 44
  const circumference = 2 * Math.PI * radius
  const strokeDashoffset = circumference * (1 - numericScore / 100)

  const features = report.risk_features || []
  const maxAbsImpact = Math.max(
    1,
    ...features.map((f) => Math.abs(Number(f.impact_score || 0))),
  )

  const whois = report.whois
  const whoisUnavailable =
    !whois ||
    whois.status === 'WHOIS Unavailable / Privacy Protected' ||
    whois.domain_age_days === null ||
    whois.domain_age_days === undefined

  const urlIntel = report.url_intel || null
  const hasUrlIntelFeatures = features.some((f) =>
    String(f.feature_name || '').startsWith('url_'),
  )
  const layer3Features = features.filter((f) => {
    const meta = LAYER3_FEATURE_META[f.feature_name]
    return Boolean(meta && meta.showInPanel !== false)
  })
  const showUrlIntelPanel = Boolean(urlIntel || hasUrlIntelFeatures)
  const imageSummary = report.channel === 'image' ? parseImageSummary(report.content) : null
  const hasSpoofingAlert = Boolean(
    urlIntel &&
      (urlIntel.trace_status === 'blocked_private_ip' ||
        urlIntel.has_punycode ||
        urlIntel.has_mixed_script ||
        (urlIntel.lookalike_brands && urlIntel.lookalike_brands.length > 0)),
  )

  return (
    <div
      data-testid="risk-card"
      className="rounded-2xl border border-slate-800 bg-slate-900/80 p-5 shadow-2xl shadow-black/40 sm:p-6"
    >
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-800 pb-4">
        <div className="flex flex-wrap items-center gap-2">
          <span className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800/80 px-2.5 py-1 text-xs font-semibold uppercase tracking-wide text-slate-200">
            <ChannelIcon className="h-3.5 w-3.5 text-cyan-400" />
            {channelInfo.label}
          </span>
          <span
            className={`inline-flex items-center rounded-full border px-2.5 py-1 text-xs font-semibold ${
              STATUS_BADGE_CLASSES[report.status] || STATUS_BADGE_CLASSES.Submitted
            }`}
          >
            {report.status}
          </span>
          <span className="text-xs text-slate-400">Report #{report.id}</span>
        </div>

        <div className="flex items-center gap-3">
          <span className="inline-flex items-center gap-1 text-xs text-slate-400">
            <Clock className="h-3.5 w-3.5" />
            {formatDateTime(report.created_at)}
          </span>
          {onClose && (
            <button
              type="button"
              onClick={onClose}
              aria-label="Close report detail"
              className="rounded-lg border border-slate-700 bg-slate-800 p-1.5 text-slate-400 transition hover:text-white"
            >
              <X className="h-4 w-4" />
            </button>
          )}
        </div>
      </div>

      {/* Risk Gauge + Submitted Content */}
      <div className="mt-5 grid gap-6 lg:grid-cols-[220px_1fr]">
        <div className="flex flex-col items-center justify-center rounded-xl border border-slate-800 bg-slate-950/70 p-4">
          <div className="relative flex h-28 w-28 items-center justify-center">
            <svg className="h-28 w-28 -rotate-90" viewBox="0 0 112 112" aria-hidden="true">
              <circle
                cx="56"
                cy="56"
                r={radius}
                fill="none"
                stroke="#1e293b"
                strokeWidth="10"
              />
              <circle
                cx="56"
                cy="56"
                r={radius}
                fill="none"
                stroke={band.strokeColor}
                strokeWidth="10"
                strokeLinecap="round"
                strokeDasharray={circumference}
                strokeDashoffset={strokeDashoffset}
              />
            </svg>
            <div className="absolute inset-0 flex flex-col items-center justify-center">
              <span
                data-testid="risk-score-value"
                className={`text-3xl font-extrabold tracking-tight ${band.textColor}`}
              >
                {numericScore}
              </span>
              <span className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
                / 100
              </span>
            </div>
          </div>

          <div
            data-testid="risk-band-label"
            className={`mt-3 inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-semibold ${band.pillClass}`}
          >
            <BandIcon className="h-3.5 w-3.5" />
            <span>{band.label}</span>
          </div>

          <div className="mt-3 w-full">
            <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
              <div
                className={`h-full rounded-full ${band.barColor}`}
                style={{ width: `${numericScore}%` }}
              />
            </div>
          </div>
        </div>

        <div className="flex flex-col justify-between gap-4">
          <div>
            <p className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              {report.channel === 'image' ? 'Image / QR Extracted Summary' : 'Analyzed Payload'}
            </p>
            {imageSummary ? (
              <div className="mt-2 space-y-2.5 rounded-xl border border-slate-800 bg-slate-950/80 p-3.5">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="rounded-md border border-cyan-500/30 bg-cyan-500/10 px-2 py-0.5 text-[11px] font-semibold uppercase text-cyan-300">
                    {imageSummary.imageType.replaceAll('_', ' ')}
                  </span>
                </div>
                <p className="max-h-28 overflow-y-auto break-words font-mono text-xs leading-relaxed text-slate-200">
                  {imageSummary.extractedText || report.content}
                </p>
                {imageSummary.links.length > 0 && (
                  <div className="border-t border-slate-800 pt-2">
                    <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                      Extracted QR / Embedded Links
                    </p>
                    <div className="mt-1.5 flex flex-wrap gap-1.5">
                      {imageSummary.links.map((link) => (
                        <code
                          key={link}
                          className="max-w-full break-all rounded-md border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] text-amber-300"
                        >
                          {link}
                        </code>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            ) : (
              <div className="mt-2 max-h-36 overflow-y-auto break-words rounded-xl border border-slate-800 bg-slate-950/80 p-3.5 font-mono text-xs leading-relaxed text-slate-200">
                {report.content}
              </div>
            )}
          </div>

          {showUrlIntelPanel && (
            <div
              data-testid="url-intel-panel"
              className="rounded-xl border border-slate-800 bg-slate-950/70 p-4"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <GitBranch className="h-4 w-4 text-cyan-400" />
                  <h3 className="text-sm font-semibold text-white">
                    Redirect Unwrapper &amp; Domain Spoofing
                  </h3>
                </div>
                <div className="flex flex-wrap items-center gap-1.5">
                  {urlIntel?.is_shortener && (
                    <span className="rounded-full border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-[11px] font-medium text-amber-300">
                      URL Shortener
                    </span>
                  )}
                  {urlIntel?.trace_status && (
                    <span
                      className={`rounded-full border px-2 py-0.5 text-[11px] font-medium ${
                        TRACE_STATUS_STYLES[urlIntel.trace_status] || TRACE_STATUS_STYLES.unreachable
                      }`}
                    >
                      {urlIntel.trace_status}
                    </span>
                  )}
                </div>
              </div>

              {urlIntel && (
                <div className="mt-3 space-y-2.5 text-xs">
                  {urlIntel.hop_chain && urlIntel.hop_chain.length > 0 ? (
                    <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-2.5">
                      <p className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                        Redirect Hop Chain ({urlIntel.redirect_count} redirect
                        {urlIntel.redirect_count === 1 ? '' : 's'})
                      </p>
                      <div className="flex flex-wrap items-center gap-1.5">
                        {urlIntel.hop_chain.map((hop, idx) => (
                          <div key={`${hop.url}-${idx}`} className="flex items-center gap-1.5">
                            <span className="inline-flex max-w-[260px] items-center gap-1.5 rounded-md border border-slate-700 bg-slate-950 px-2 py-1 font-mono text-[11px] text-slate-200">
                              <span className="truncate" title={hop.url}>
                                {hop.url}
                              </span>
                              <span className="shrink-0 rounded bg-slate-800 px-1.5 py-0.5 text-[10px] font-semibold text-cyan-300">
                                {hop.status_code}
                              </span>
                            </span>
                            {(idx < urlIntel.hop_chain.length - 1 ||
                              (urlIntel.final_url && urlIntel.final_url !== hop.url)) && (
                              <ArrowRight className="h-3.5 w-3.5 shrink-0 text-slate-500" />
                            )}
                          </div>
                        ))}
                        {urlIntel.final_url &&
                          urlIntel.final_url !==
                            urlIntel.hop_chain[urlIntel.hop_chain.length - 1]?.url && (
                            <span className="inline-flex max-w-[260px] items-center gap-1.5 rounded-md border border-rose-500/40 bg-rose-500/10 px-2 py-1 font-mono text-[11px] text-rose-200">
                              <span className="truncate" title={urlIntel.final_url}>
                                {urlIntel.final_url}
                              </span>
                            </span>
                          )}
                      </div>
                    </div>
                  ) : (
                    <div className="rounded-lg border border-slate-800 bg-slate-900/70 px-3 py-2 text-slate-300">
                      {urlIntel.trace_status === 'ok'
                        ? `Direct URL — no redirects detected (${urlIntel.original_url})`
                        : urlIntel.trace_status === 'blocked_private_ip'
                          ? `SSRF guard blocked private/local target: ${urlIntel.final_url}`
                          : `Live redirect trace did not complete (${urlIntel.trace_status})`}
                    </div>
                  )}

                  {urlIntel.trace_status === 'blocked_private_ip' && (
                    <div className="flex items-start gap-2 rounded-lg border border-rose-500/40 bg-rose-500/15 p-2.5 text-rose-200">
                      <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
                      <div>
                        <p className="font-semibold">SSRF / Private Network Target Blocked</p>
                        <p className="mt-0.5 text-rose-200/80">
                          Destination <code className="text-rose-100">{urlIntel.final_url}</code>{' '}
                          resolved to a private, loopback, or disallowed scheme target.
                        </p>
                      </div>
                    </div>
                  )}

                  {(urlIntel.has_punycode || urlIntel.has_mixed_script) && (
                    <div className="flex items-start gap-2 rounded-lg border border-amber-500/35 bg-amber-500/10 p-2.5 text-amber-200">
                      <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
                      <div>
                        <p className="font-semibold">Punycode / Homograph Spoofing Signal</p>
                        <p className="mt-0.5 text-amber-200/85">
                          Decoded Unicode domain:{' '}
                          <code className="rounded bg-slate-950 px-1.5 py-0.5 text-amber-300">
                            {urlIntel.decoded_domain || urlIntel.final_url}
                          </code>
                          {urlIntel.has_mixed_script ? ' (mixed Unicode scripts detected)' : ''}
                        </p>
                      </div>
                    </div>
                  )}

                  {urlIntel.lookalike_brands && urlIntel.lookalike_brands.length > 0 && (
                    <div className="flex items-start gap-2 rounded-lg border border-rose-500/40 bg-rose-500/10 p-2.5 text-rose-200">
                      <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
                      <div>
                        <p className="font-semibold">
                          Brand Lookalike / Typosquat Detected:{' '}
                          {urlIntel.lookalike_brands.join(', ')}
                        </p>
                        {urlIntel.lookalike_targets && urlIntel.lookalike_targets.length > 0 && (
                          <p className="mt-0.5 text-rose-200/80">
                            Official domain(s): {urlIntel.lookalike_targets.join(', ')}
                          </p>
                        )}
                      </div>
                    </div>
                  )}

                  {!hasSpoofingAlert && (
                    <div className="flex items-center gap-2 rounded-lg border border-emerald-500/25 bg-emerald-500/10 px-3 py-2 text-emerald-200">
                      <ShieldCheck className="h-4 w-4 shrink-0 text-emerald-400" />
                      <span>No Punycode or protected brand lookalike spoofing detected.</span>
                    </div>
                  )}
                </div>
              )}
            </div>
          )}

          {report.channel === 'url' && (
            <div
              data-testid="whois-panel"
              className="rounded-xl border border-slate-800 bg-slate-950/70 p-4"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Globe className="h-4 w-4 text-cyan-400" />
                  <h3 className="text-sm font-semibold text-white">WHOIS &amp; Domain Age</h3>
                </div>
                {whois && (
                  <span
                    className={`rounded-full border px-2 py-0.5 text-[11px] font-medium ${
                      whoisUnavailable
                        ? 'border-amber-500/30 bg-amber-500/10 text-amber-300'
                        : 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                    }`}
                  >
                    {whois.cached ? 'Cached Lookup' : 'Live Lookup'}
                  </span>
                )}
              </div>

              {whoisUnavailable ? (
                <div className="mt-3 flex items-start gap-2.5 rounded-lg border border-amber-500/25 bg-amber-500/10 p-3 text-xs text-amber-200">
                  <Info className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
                  <div>
                    <p className="font-semibold">
                      {whois?.status || 'WHOIS Unavailable / Privacy Protected'}
                    </p>
                    <p className="mt-0.5 text-amber-200/80">
                      {whois?.domain ? `Domain: ${whois.domain} — ` : ''}
                      Registration age could not be confirmed; treated as an additional risk signal.
                    </p>
                  </div>
                </div>
              ) : (
                <dl className="mt-3 grid grid-cols-2 gap-3 text-xs sm:grid-cols-4">
                  <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-2.5">
                    <dt className="text-slate-400">Domain</dt>
                    <dd className="mt-0.5 truncate font-semibold text-slate-100" title={whois.domain}>
                      {whois.domain}
                    </dd>
                  </div>
                  <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-2.5">
                    <dt className="text-slate-400">Registrar</dt>
                    <dd
                      className="mt-0.5 truncate font-semibold text-slate-100"
                      title={whois.registrar || 'Unknown'}
                    >
                      {whois.registrar || 'Unknown'}
                    </dd>
                  </div>
                  <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-2.5">
                    <dt className="text-slate-400">Created On</dt>
                    <dd className="mt-0.5 font-semibold text-slate-100">
                      {whois.creation_date
                        ? new Date(whois.creation_date).toLocaleDateString()
                        : 'N/A'}
                    </dd>
                  </div>
                  <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-2.5">
                    <dt className="text-slate-400">Domain Age</dt>
                    <dd
                      className={`mt-0.5 font-semibold ${
                        whois.domain_age_days < 30 ? 'text-rose-400' : 'text-emerald-400'
                      }`}
                    >
                      {whois.domain_age_days} days
                    </dd>
                  </div>
                </dl>
              )}
            </div>
          )}

          {layer3Features.length > 0 && (
            <div
              data-testid="layer3-intel-panel"
              className="rounded-xl border border-slate-800 bg-slate-950/70 p-4"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <ShieldAlert className="h-4 w-4 text-cyan-400" />
                  <h3 className="text-sm font-semibold text-white">
                    Layer 3 Threat &amp; Certificate Intelligence
                  </h3>
                </div>
                <span className="rounded-full border border-cyan-500/30 bg-cyan-500/10 px-2 py-0.5 text-[11px] font-medium text-cyan-300">
                  {layer3Features.length} signal{layer3Features.length === 1 ? '' : 's'}
                </span>
              </div>
              <div className="mt-3 flex flex-wrap gap-2">
                {layer3Features.map((feat) => {
                  const meta = LAYER3_FEATURE_META[feat.feature_name]
                  return (
                    <span
                      key={feat.id || `${feat.feature_name}-${feat.feature_value}`}
                      className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 text-xs font-medium ${meta.badgeClass}`}
                    >
                      <span>{meta.label}:</span>
                      <span className="font-mono text-[11px]">{feat.feature_value}</span>
                    </span>
                  )
                })}
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Explainable Features */}
      <div className="mt-6 border-t border-slate-800 pt-5">
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-semibold text-white">Why It Was Flagged</h3>
          <span className="text-xs text-slate-400">
            Top {features.length} explainable signal{features.length === 1 ? '' : 's'}
          </span>
        </div>

        {features.length === 0 ? (
          <p className="mt-3 text-sm text-slate-400">
            No individual feature contributions were recorded for this report.
          </p>
        ) : (
          <div data-testid="risk-features-list" className="mt-3 space-y-2.5">
            {features.map((feature) => {
              const impact = Number(feature.impact_score || 0)
              const isRiskDriver = impact > 0
              const widthPct = Math.max(8, Math.round((Math.abs(impact) / maxAbsImpact) * 100))
              const layer3Meta = LAYER3_FEATURE_META[feature.feature_name]

              return (
                <div
                  key={feature.id || `${feature.feature_name}-${feature.feature_value}`}
                  className="rounded-xl border border-slate-800 bg-slate-950/70 p-3.5"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[11px] font-semibold ${
                          isRiskDriver
                            ? 'border-rose-500/30 bg-rose-500/10 text-rose-300'
                            : 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                        }`}
                      >
                        {isRiskDriver ? (
                          <AlertTriangle className="h-3 w-3" />
                        ) : (
                          <CheckCircle2 className="h-3 w-3" />
                        )}
                        {isRiskDriver ? 'Risk Signal' : 'Safe Signal'}
                      </span>
                      {layer3Meta && (
                        <>
                          <span
                            className={`rounded-md border px-2 py-0.5 text-[11px] font-semibold ${layer3Meta.badgeClass}`}
                          >
                            {layer3Meta.badge}
                          </span>
                          <span className="text-xs font-semibold text-white">
                            {layer3Meta.label}
                          </span>
                        </>
                      )}
                      <code className="rounded bg-slate-800/90 px-2 py-0.5 text-xs text-cyan-300">
                        {feature.feature_name}
                      </code>
                      <span className="rounded bg-slate-800 px-2 py-0.5 text-xs text-slate-300">
                        {feature.feature_value}
                      </span>
                    </div>
                    <span
                      className={`font-mono text-xs font-semibold ${
                        isRiskDriver ? 'text-rose-400' : 'text-emerald-400'
                      }`}
                    >
                      impact {impact >= 0 ? `+${impact.toFixed(4)}` : impact.toFixed(4)}
                    </span>
                  </div>

                  <p className="mt-2 text-xs leading-relaxed text-slate-300">
                    {feature.description}
                  </p>

                  <div className="mt-2.5 h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                    <div
                      className={`h-full rounded-full ${
                        isRiskDriver ? 'bg-rose-500' : 'bg-emerald-500'
                      }`}
                      style={{ width: `${widthPct}%` }}
                    />
                  </div>
                </div>
              )
            })}
          </div>
        )}
      </div>

      {/* Analyst Review History (when available) */}
      {report.review_logs && report.review_logs.length > 0 && (
        <div className="mt-6 border-t border-slate-800 pt-5">
          <h3 className="text-sm font-semibold text-white">Analyst Review Audit Trail</h3>
          <div className="mt-3 space-y-2">
            {report.review_logs.map((log) => (
              <div
                key={log.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/60 px-3.5 py-2.5 text-xs"
              >
                <div>
                  <span className="font-semibold text-slate-200">
                    {log.previous_status} &rarr; {log.new_status}
                  </span>
                  {log.notes && <p className="mt-1 text-slate-400">{log.notes}</p>}
                </div>
                <span className="text-slate-500">{formatDateTime(log.reviewed_at)}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  )
}
