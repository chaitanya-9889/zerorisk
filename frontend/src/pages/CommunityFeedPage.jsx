import { useEffect, useState } from 'react'
import {
  AlertCircle,
  Check,
  ChevronLeft,
  ChevronRight,
  Copy,
  Link2,
  Loader2,
  Mail,
  MessageSquare,
  QrCode,
  RefreshCw,
  Search,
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

function scoreToneClass(score) {
  if (score >= 70) return 'text-red-400'
  if (score >= 30) return 'text-amber-400'
  return 'text-emerald-400'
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
      // Clipboard API may be unavailable in restricted contexts.
    }
  }

  const toggleExpand = (reportId) => {
    setExpandedIds((prev) => ({ ...prev, [reportId]: !prev[reportId] }))
  }

  const currentPage = Math.floor(offset / PAGE_LIMIT) + 1
  const totalPages = Math.max(1, Math.ceil(total / PAGE_LIMIT))

  return (
    <div className="mx-auto max-w-6xl px-4 py-8 sm:px-6">
      {/* Header */}
      <div className="mb-5 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-baseline gap-3">
          <h1 className="text-xl font-semibold tracking-tight text-white">Community Feed</h1>
          <span className="font-mono text-xs tabular-nums text-zinc-400">{total} confirmed</span>
        </div>

        <button
          type="button"
          onClick={handleRefresh}
          disabled={loading}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700/80 bg-[#12161F]/80 px-3 py-1.5 text-xs font-medium text-zinc-200 transition-colors hover:border-slate-500 disabled:opacity-50"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          <span>Refresh</span>
        </button>
      </div>

      {/* Compact Active Scam Waves Strip */}
      {topWaves.length > 0 && (
        <div className="glass-panel mb-4 flex flex-wrap items-center gap-2 px-4 py-2.5">
          <span className="text-[11px] font-medium uppercase tracking-wider text-zinc-400">
            Active Waves:
          </span>
          {topWaves.map((wave) => {
            const isActive = activeSearch === wave.indicator
            return (
              <button
                key={wave.cluster_key}
                type="button"
                onClick={() => handleWaveChipClick(wave.indicator)}
                className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-1 font-mono text-[11px] transition-colors ${
                  isActive
                    ? 'border-amber-400/70 bg-amber-500/20 text-amber-200'
                    : 'border-slate-700/70 bg-[#0B0E14]/80 text-amber-300 hover:border-amber-500/50'
                }`}
              >
                <span>{wave.indicator}</span>
                <span className="tabular-nums text-zinc-400">{wave.match_count}x</span>
              </button>
            )
          })}
        </div>
      )}

      {/* Search & Channel Tabs */}
      <div className="glass-panel mb-5 flex flex-wrap items-center justify-between gap-3 px-3.5 py-2.5">
        <div className="inline-flex rounded-lg border border-slate-800/80 bg-[#0B0E14]/80 p-0.5">
          {CHANNEL_FILTERS.map((ch) => (
            <button
              key={ch.id}
              type="button"
              onClick={() => {
                setLoading(true)
                setOffset(0)
                setChannelFilter(ch.id)
              }}
              className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors ${
                channelFilter === ch.id
                  ? 'border border-cyan-400/60 bg-cyan-400/10 text-cyan-300'
                  : 'border border-transparent text-zinc-400 hover:text-zinc-100'
              }`}
            >
              {ch.label}
            </button>
          ))}
        </div>

        <form onSubmit={handleSearchSubmit} className="flex w-full items-center gap-1.5 sm:w-auto">
          <div className="relative flex-1 sm:w-72">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-zinc-500" />
            <input
              type="text"
              value={searchInput}
              onChange={(e) => setSearchInput(e.target.value)}
              placeholder="Search keyword, domain, bank, or VPA..."
              className="w-full rounded-lg border border-slate-700/70 bg-[#0B0E14]/80 py-1.5 pl-8 pr-3 text-xs text-zinc-100 placeholder-zinc-500 transition-colors focus:border-cyan-400 focus:outline-none"
            />
          </div>
          <button
            type="submit"
            className="rounded-lg bg-cyan-400 px-3 py-1.5 text-xs font-semibold text-zinc-950 transition-colors hover:bg-cyan-300"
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
              className="rounded-lg px-2 py-1.5 text-xs text-zinc-400 hover:text-zinc-100"
            >
              Clear
            </button>
          )}
        </form>
      </div>

      {error && (
        <div
          role="alert"
          className="mb-5 flex items-start gap-2 rounded-lg border border-red-500/35 bg-red-500/10 px-3 py-2.5 text-xs text-red-300"
        >
          <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-red-400" />
          <span>{error}</span>
        </div>
      )}

      {/* Feed Rows */}
      {loading ? (
        <div className="glass-panel flex items-center justify-center py-14 text-xs text-zinc-400">
          <Loader2 className="mr-2 h-4 w-4 animate-spin text-cyan-400" />
          Loading verified threats...
        </div>
      ) : items.length === 0 ? (
        <div className="glass-panel p-10 text-center text-[13px] text-zinc-300">
          No confirmed scam reports match your current filter or search query.
        </div>
      ) : (
        <div className="glass-panel divide-y divide-slate-800/80 overflow-hidden">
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
            const flags =
              positiveFlags.length > 0 ? positiveFlags : (item.risk_features || []).slice(0, 3)

            return (
              <article
                key={item.id}
                data-testid="feed-threat-card"
                className="space-y-2.5 px-4 py-4 sm:px-5"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="inline-flex items-center gap-1 font-mono text-[11px] uppercase text-zinc-300">
                      <ChannelIcon className="h-3.5 w-3.5 text-cyan-400" />
                      {meta.label}
                    </span>
                    <span className="rounded border border-red-500/30 bg-red-500/10 px-1.5 py-0.5 text-[10px] font-medium text-red-300">
                      Confirmed
                    </span>
                    {wave?.is_active_wave && (
                      <span className="rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 font-mono text-[10px] text-amber-300">
                        {wave.label}
                      </span>
                    )}
                    <span
                      className="font-mono text-[11px] tabular-nums text-zinc-500"
                      title={new Date(item.updated_at || item.created_at).toLocaleString()}
                    >
                      {formatRelativeTime(item.updated_at || item.created_at, referenceMs)}
                    </span>
                  </div>

                  <div className="flex items-center gap-3">
                    <span
                      className={`font-mono text-xs font-semibold tabular-nums ${scoreToneClass(
                        score,
                      )}`}
                    >
                      {score} / 100
                    </span>
                    <button
                      type="button"
                      onClick={() => handleCopyDefanged(item.id, item.content)}
                      className="inline-flex items-center gap-1 rounded-lg border border-slate-700/80 bg-[#0B0E14]/80 px-2 py-1 text-[11px] font-medium text-zinc-300 transition-colors hover:border-slate-500 hover:text-zinc-100"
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

                {/* Defanged Plain-Text Indicator (never clickable) */}
                <p
                  data-testid="feed-defanged-text"
                  className="break-all rounded-lg border border-slate-700/70 bg-[#0B0E14]/80 px-3 py-2 font-mono text-xs leading-relaxed text-zinc-100"
                >
                  {visibleText}
                </p>

                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-1.5">
                    {flags.map((flag) => (
                      <span
                        key={flag.id || `${flag.feature_name}-${flag.feature_value}`}
                        title={flag.description}
                        className="rounded border border-red-500/25 bg-red-500/10 px-1.5 py-0.5 font-mono text-[10px] text-red-300"
                      >
                        {flag.feature_name} ({flag.feature_value})
                      </span>
                    ))}
                  </div>
                  {isLong && (
                    <button
                      type="button"
                      onClick={() => toggleExpand(item.id)}
                      className="text-[11px] font-medium text-cyan-400 underline-offset-2 hover:text-cyan-300 hover:underline"
                    >
                      {isExpanded ? 'Show less' : 'Expand'}
                    </button>
                  )}
                </div>
              </article>
            )
          })}
        </div>
      )}

      {/* Pagination */}
      {total > PAGE_LIMIT && (
        <div className="mt-4 flex items-center justify-between text-xs text-zinc-400">
          <span className="font-mono tabular-nums">
            Page {currentPage} / {totalPages} ({total} total)
          </span>
          <div className="flex items-center gap-1.5">
            <button
              type="button"
              disabled={offset === 0 || loading}
              onClick={() => {
                setLoading(true)
                setOffset((prev) => Math.max(0, prev - PAGE_LIMIT))
              }}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-700/80 bg-[#12161F]/80 px-2.5 py-1 font-medium text-zinc-200 transition-colors hover:border-slate-500 disabled:opacity-40"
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
              className="inline-flex items-center gap-1 rounded-lg border border-slate-700/80 bg-[#12161F]/80 px-2.5 py-1 font-medium text-zinc-200 transition-colors hover:border-slate-500 disabled:opacity-40"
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
