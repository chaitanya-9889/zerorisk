import { useEffect, useState } from 'react'
import {
  AlertCircle,
  AlertTriangle,
  Check,
  ChevronLeft,
  ChevronRight,
  Copy,
  Flame,
  Globe,
  Link2,
  Loader2,
  Mail,
  MessageSquare,
  QrCode,
  RefreshCw,
  Search,
  ShieldAlert,
} from 'lucide-react'
import apiClient, { extractApiError } from '../api/client'

const PAGE_LIMIT = 12

const CHANNEL_FILTERS = [
  { id: 'all', label: 'All' },
  { id: 'url', label: 'URL' },
  { id: 'sms', label: 'SMS' },
  { id: 'email', label: 'Email' },
  { id: 'image', label: 'Image / QR' },
]

const CHANNEL_META = {
  url: { label: 'URL', icon: Link2 },
  sms: { label: 'SMS', icon: MessageSquare },
  email: { label: 'Email', icon: Mail },
  image: { label: 'Image / QR', icon: QrCode },
}

function defangContent(raw) {
  return String(raw || '')
    .replace(/https:\/\//gi, 'hxxps://')
    .replace(/http:\/\//gi, 'hxxp://')
    .replace(/([a-z0-9-])\.([a-z]{2,})/gi, '$1[.]$2')
}

function formatRelativeTime(isoValue, referenceMs) {
  if (!isoValue) return 'Recently'
  const ts = new Date(isoValue).getTime()
  if (Number.isNaN(ts)) return String(isoValue)
  const diffSec = Math.max(0, Math.floor((referenceMs - ts) / 1000))
  if (diffSec < 60) return 'Just now'
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`
  return `${Math.floor(diffSec / 86400)}d ago`
}

function scorePillClass(score) {
  if (score >= 70) return 'border-rose-500/40 bg-rose-500/15 text-rose-300'
  if (score >= 30) return 'border-amber-500/40 bg-amber-500/15 text-amber-300'
  return 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
}

export default function CommunityFeedPage() {
  const [items, setItems] = useState([])
  const [topWaves, setTopWaves] = useState([])
  const [total, setTotal] = useState(0)
  const [offset, setOffset] = useState(0)
  const [channelFilter, setChannelFilter] = useState('all')
  const [searchInput, setSearchInput] = useState('')
  const [activeSearch, setActiveSearch] = useState('')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [referenceMs, setReferenceMs] = useState(() => Date.now())
  const [expandedIds, setExpandedIds] = useState({})
  const [copiedId, setCopiedId] = useState(null)

  useEffect(() => {
    let cancelled = false
    const params = { limit: PAGE_LIMIT, offset }
    if (channelFilter !== 'all') params.channel = channelFilter
    if (activeSearch.trim()) params.search = activeSearch.trim()

    apiClient
      .get('/reports/feed', { params })
      .then((response) => {
        if (cancelled) return
        setItems(response.data?.items || [])
        setTopWaves(response.data?.top_waves || [])
        setTotal(response.data?.total ?? 0)
        setReferenceMs(Date.now())
        setError('')
      })
      .catch((err) => {
        if (cancelled) return
        setError(extractApiError(err, 'Unable to load the public Community Threat Feed.'))
      })
      .finally(() => {
        if (!cancelled) {
          setLoading(false)
        }
      })

    return () => {
      cancelled = true
    }
  }, [channelFilter, activeSearch, offset])

  const handleRefresh = async () => {
    setLoading(true)
    setError('')
    try {
      const params = { limit: PAGE_LIMIT, offset }
      if (channelFilter !== 'all') params.channel = channelFilter
      if (activeSearch.trim()) params.search = activeSearch.trim()
      const response = await apiClient.get('/reports/feed', { params })
      setItems(response.data?.items || [])
      setTopWaves(response.data?.top_waves || [])
      setTotal(response.data?.total ?? 0)
      setReferenceMs(Date.now())
    } catch (err) {
      setError(extractApiError(err, 'Unable to load the public Community Threat Feed.'))
    } finally {
      setLoading(false)
    }
  }

  const handleSearchSubmit = (e) => {
    e.preventDefault()
    setLoading(true)
    setOffset(0)
    setActiveSearch(searchInput.trim())
  }

  const handleWaveChipClick = (indicator) => {
    const nextQuery = activeSearch === indicator ? '' : indicator
    setLoading(true)
    setOffset(0)
    setSearchInput(nextQuery)
    setActiveSearch(nextQuery)
  }

  const handleCopyDefanged = async (reportId, content) => {
    const safeText = defangContent(content)
    try {
      await navigator.clipboard.writeText(safeText)
      setCopiedId(reportId)
      setTimeout(() => {
        setCopiedId((current) => (current === reportId ? null : current))
      }, 2000)
    } catch {
      // Clipboard API may be unavailable in restricted contexts; fail silently.
    }
  }

  const toggleExpand = (reportId) => {
    setExpandedIds((prev) => ({ ...prev, [reportId]: !prev[reportId] }))
  }

  const currentPage = Math.floor(offset / PAGE_LIMIT) + 1
  const totalPages = Math.max(1, Math.ceil(total / PAGE_LIMIT))

  return (
    <div className="mx-auto max-w-6xl px-4 py-8 sm:px-6">
      {/* Hero Header */}
      <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
        <div>
          <div className="inline-flex items-center gap-2 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3 py-1 text-xs font-semibold text-emerald-300">
            <Globe className="h-3.5 w-3.5" />
            <span>Public Verified Scam Intelligence</span>
          </div>
          <h1 className="mt-3 text-2xl font-bold tracking-tight text-white sm:text-3xl">
            Community Threat Feed
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Search <span className="font-semibold text-white">{total}</span> analyst-confirmed
            phishing links, UPI/KYC lures, and QR scams (defanged for safe inspection).
          </p>
        </div>

        <button
          type="button"
          onClick={handleRefresh}
          disabled={loading}
          className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900 px-3.5 py-2 text-xs font-semibold text-slate-200 transition hover:border-slate-500 hover:text-white disabled:opacity-50"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          <span>Refresh</span>
        </button>
      </div>

      {/* Active Scam Waves Highlight Strip */}
      {topWaves.length > 0 && (
        <div className="mb-6 rounded-2xl border border-amber-500/30 bg-gradient-to-r from-amber-500/10 via-slate-900/90 to-rose-500/10 p-4">
          <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-amber-300">
            <Flame className="h-4 w-4 text-amber-400" />
            <span>Active Confirmed Scam Waves (Click to Filter)</span>
          </div>
          <div className="mt-3 flex flex-wrap gap-2">
            {topWaves.map((wave) => {
              const isActive = activeSearch === wave.indicator
              return (
                <button
                  key={wave.cluster_key}
                  type="button"
                  onClick={() => handleWaveChipClick(wave.indicator)}
                  className={`inline-flex items-center gap-2 rounded-full border px-3 py-1.5 text-xs font-semibold transition ${
                    isActive
                      ? 'border-amber-300 bg-amber-400 text-slate-950'
                      : 'border-amber-500/40 bg-slate-950/80 text-amber-200 hover:border-amber-400 hover:bg-amber-500/15'
                  }`}
                >
                  <span className="font-mono">{wave.indicator}</span>
                  <span
                    className={`rounded-full px-1.5 py-0.5 text-[10px] font-bold ${
                      isActive ? 'bg-slate-950/20 text-slate-950' : 'bg-amber-500/20 text-amber-300'
                    }`}
                  >
                    {wave.match_count}x
                  </span>
                </button>
              )
            })}
          </div>
        </div>
      )}

      {/* Search & Channel Filters */}
      <div className="mb-6 flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-slate-800 bg-slate-900/75 p-4">
        <div className="flex flex-wrap items-center gap-1.5">
          {CHANNEL_FILTERS.map((ch) => (
            <button
              key={ch.id}
              type="button"
              onClick={() => {
                setLoading(true)
                setOffset(0)
                setChannelFilter(ch.id)
              }}
              className={`rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
                channelFilter === ch.id
                  ? 'bg-cyan-500 text-slate-950'
                  : 'bg-slate-950 text-slate-400 hover:text-white'
              }`}
            >
              {ch.label}
            </button>
          ))}
        </div>

        <form onSubmit={handleSearchSubmit} className="flex w-full items-center gap-2 sm:w-auto">
          <div className="relative flex-1 sm:w-72">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
            <input
              type="text"
              value={searchInput}
              onChange={(e) => setSearchInput(e.target.value)}
              placeholder="Search keyword, domain, bank, or VPA..."
              className="w-full rounded-lg border border-slate-700 bg-slate-950 py-1.5 pl-8 pr-3 text-xs text-white placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
            />
          </div>
          <button
            type="submit"
            className="rounded-lg bg-cyan-500 px-3.5 py-1.5 text-xs font-semibold text-slate-950 transition hover:bg-cyan-400"
          >
            Search
          </button>
          {activeSearch && (
            <button
              type="button"
              onClick={() => {
                setLoading(true)
                setOffset(0)
                setSearchInput('')
                setActiveSearch('')
              }}
              className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-400 hover:text-white"
            >
              Clear
            </button>
          )}
        </form>
      </div>

      {error && (
        <div
          role="alert"
          className="mb-5 flex items-start gap-2.5 rounded-xl border border-rose-500/40 bg-rose-500/10 p-4 text-xs text-rose-200"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
          <span>{error}</span>
        </div>
      )}

      {/* Threat Cards */}
      {loading ? (
        <div className="flex items-center justify-center rounded-2xl border border-slate-800 bg-slate-900/60 py-16 text-sm text-slate-400">
          <Loader2 className="mr-2.5 h-5 w-5 animate-spin text-cyan-400" />
          Loading verified threats...
        </div>
      ) : items.length === 0 ? (
        <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-10 text-center">
          <p className="text-sm font-medium text-slate-300">
            No confirmed scam reports match your current filter or search query.
          </p>
        </div>
      ) : (
        <div className="space-y-4">
          {items.map((item) => {
            const meta = CHANNEL_META[item.channel] || CHANNEL_META.url
            const ChannelIcon = meta.icon
            const score = Math.round(Number(item.risk_score ?? 0))
            const wave = item.wave_cluster
            const safeText = defangContent(item.content)
            const isLong = safeText.length > 240
            const isExpanded = Boolean(expandedIds[item.id])
            const visibleText = isLong && !isExpanded ? `${safeText.slice(0, 240)}...` : safeText
            const positiveFlags = (item.risk_features || []).filter((f) => Number(f.impact_score) > 0)
            const flags = positiveFlags.length > 0 ? positiveFlags : (item.risk_features || []).slice(0, 3)

            return (
              <article
                key={item.id}
                data-testid="feed-threat-card"
                className="rounded-2xl border border-slate-800 bg-slate-900/80 p-5 shadow-lg shadow-black/30"
              >
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1 text-xs font-semibold uppercase text-slate-200">
                      <ChannelIcon className="h-3.5 w-3.5 text-cyan-400" />
                      {meta.label}
                    </span>

                    <span className="inline-flex items-center gap-1 rounded-full border border-rose-500/40 bg-rose-500/15 px-2.5 py-0.5 text-xs font-semibold text-rose-300">
                      <ShieldAlert className="h-3.5 w-3.5" />
                      Confirmed
                    </span>

                    {wave?.is_active_wave && (
                      <span className="inline-flex items-center gap-1 rounded-full border border-amber-500/40 bg-amber-500/15 px-2.5 py-0.5 text-xs font-semibold text-amber-200">
                        <Flame className="h-3.5 w-3.5 text-amber-400" />
                        {wave.label}
                      </span>
                    )}

                    <span
                      className="text-xs text-slate-500"
                      title={new Date(item.updated_at || item.created_at).toLocaleString()}
                    >
                      {formatRelativeTime(item.updated_at || item.created_at, referenceMs)}
                    </span>
                  </div>

                  <span
                    className={`rounded-xl border px-3 py-1 text-xs font-bold ${scorePillClass(
                      score,
                    )}`}
                  >
                    Risk {score}/100
                  </span>
                </div>

                {/* Defanged Plain-Text Indicator (never clickable) */}
                <div className="mt-3.5 rounded-xl border border-slate-800 bg-slate-950/90 p-3.5">
                  <div className="flex flex-wrap items-center justify-between gap-2 pb-2">
                    <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                      Defanged Threat Indicator
                    </span>
                    <div className="flex items-center gap-2">
                      {isLong && (
                        <button
                          type="button"
                          onClick={() => toggleExpand(item.id)}
                          className="text-[11px] font-medium text-cyan-400 hover:text-cyan-300"
                        >
                          {isExpanded ? 'Show less' : 'Expand'}
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() => handleCopyDefanged(item.id, item.content)}
                        className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-900 px-2 py-0.5 text-[11px] font-medium text-slate-300 transition hover:border-slate-500 hover:text-white"
                      >
                        {copiedId === item.id ? (
                          <>
                            <Check className="h-3 w-3 text-emerald-400" />
                            <span className="text-emerald-300">Copied</span>
                          </>
                        ) : (
                          <>
                            <Copy className="h-3 w-3" />
                            <span>Copy Defanged</span>
                          </>
                        )}
                      </button>
                    </div>
                  </div>
                  <p
                    data-testid="feed-defanged-text"
                    className="break-all font-mono text-xs leading-relaxed text-slate-200"
                  >
                    {visibleText}
                  </p>
                </div>

                {/* Top Explainable Red Flags */}
                {flags.length > 0 && (
                  <div className="mt-3 flex flex-wrap items-center gap-1.5">
                    <span className="mr-1 inline-flex items-center gap-1 text-[11px] font-semibold text-slate-400">
                      <AlertTriangle className="h-3 w-3 text-rose-400" />
                      Why It Was Flagged:
                    </span>
                    {flags.map((flag) => (
                      <span
                        key={flag.id || `${flag.feature_name}-${flag.feature_value}`}
                        title={flag.description}
                        className="inline-flex items-center gap-1 rounded-md border border-rose-500/25 bg-rose-500/10 px-2 py-0.5 text-[11px] text-rose-200"
                      >
                        <code className="text-rose-300">{flag.feature_name}</code>
                        <span className="text-rose-200/75">({flag.feature_value})</span>
                      </span>
                    ))}
                  </div>
                )}
              </article>
            )
          })}
        </div>
      )}

      {/* Pagination */}
      {total > PAGE_LIMIT && (
        <div className="mt-6 flex items-center justify-between rounded-xl border border-slate-800 bg-slate-900/70 px-4 py-3 text-xs text-slate-300">
          <span>
            Page {currentPage} of {totalPages} ({total} total confirmed threats)
          </span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={offset === 0 || loading}
              onClick={() => {
                setLoading(true)
                setOffset((prev) => Math.max(0, prev - PAGE_LIMIT))
              }}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 font-semibold text-slate-200 transition hover:border-slate-500 disabled:opacity-40"
            >
              <ChevronLeft className="h-3.5 w-3.5" />
              <span>Previous</span>
            </button>
            <button
              type="button"
              disabled={offset + PAGE_LIMIT >= total || loading}
              onClick={() => {
                setLoading(true)
                setOffset((prev) => prev + PAGE_LIMIT)
              }}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 font-semibold text-slate-200 transition hover:border-slate-500 disabled:opacity-40"
            >
              <span>Next</span>
              <ChevronRight className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      )}
    </div>
  )
}
