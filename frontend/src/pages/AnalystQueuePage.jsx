import { useCallback, useEffect, useMemo, useState } from 'react'
import {
  AlertCircle,
  CheckCircle2,
  ClipboardCheck,
  Link2,
  Loader2,
  Mail,
  MessageSquare,
  QrCode,
  RefreshCw,
  Search,
} from 'lucide-react'
import apiClient, { extractApiError } from '../api/client'
import RiskCard from '../components/RiskCard'

const STATUS_FILTERS = [
  { id: 'all', label: 'All Queue' },
  { id: 'Auto-scored', label: 'Auto-scored' },
  { id: 'Under Review', label: 'Under Review' },
]

const CHANNEL_FILTERS = [
  { id: 'all', label: 'All' },
  { id: 'url', label: 'URL' },
  { id: 'sms', label: 'SMS' },
  { id: 'email', label: 'Email' },
  { id: 'image', label: 'Image / QR' },
]

const MIN_RISK_FILTERS = [
  { value: 0, label: 'Any' },
  { value: 40, label: '>= 40' },
  { value: 70, label: '>= 70' },
]

const QUICK_NOTE_TEMPLATES = [
  'Verified phishing credential lure',
  'Confirmed Indian UPI / KYC scam wave',
  'Legitimate transactional message',
]

const CHANNEL_ICONS = {
  url: Link2,
  sms: MessageSquare,
  email: Mail,
  image: QrCode,
}

const CHANNEL_LABELS = {
  url: 'URL',
  sms: 'SMS',
  email: 'Email',
  image: 'Image / QR',
}

const STATUS_BADGES = {
  'Auto-scored': 'border-cyan-500/30 bg-cyan-500/15 text-cyan-300',
  'Under Review': 'border-amber-500/30 bg-amber-500/10 text-amber-300',
  Confirmed: 'border-red-500/30 bg-red-500/10 text-red-300',
  'False Positive': 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300',
}

function scoreToneClass(score) {
  if (score >= 70) return 'text-red-400'
  if (score >= 30) return 'text-amber-400'
  return 'text-emerald-400'
}

export default function AnalystQueuePage() {
  const [items, setItems] = useState([])
  const [total, setTotal] = useState(0)
  const [loadingQueue, setLoadingQueue] = useState(true)
  const [queueError, setQueueError] = useState('')

  const [statusFilter, setStatusFilter] = useState('all')
  const [channelFilter, setChannelFilter] = useState('all')
  const [minRisk, setMinRisk] = useState(0)
  const [searchInput, setSearchInput] = useState('')
  const [activeSearch, setActiveSearch] = useState('')
  const [activeWavesOnly, setActiveWavesOnly] = useState(false)

  const [selectedId, setSelectedId] = useState(null)
  const [selectedDetail, setSelectedDetail] = useState(null)
  const [loadingDetail, setLoadingDetail] = useState(false)
  const [detailError, setDetailError] = useState('')

  const [notes, setNotes] = useState('')
  const [transitioning, setTransitioning] = useState(false)
  const [actionError, setActionError] = useState('')
  const [actionSuccess, setActionSuccess] = useState('')

  const fetchQueue = useCallback(async () => {
    setLoadingQueue(true)
    setQueueError('')
    try {
      const params = { limit: 50, offset: 0 }
      if (statusFilter !== 'all') params.status = statusFilter
      if (channelFilter !== 'all') params.channel = channelFilter
      if (minRisk > 0) params.min_risk = minRisk
      if (activeSearch.trim()) params.search = activeSearch.trim()
      if (activeWavesOnly) params.active_waves_only = true

      const response = await apiClient.get('/analyst/queue', { params })
      setItems(response.data?.items || [])
      setTotal(response.data?.total ?? 0)
    } catch (err) {
      setQueueError(extractApiError(err, 'Failed to load analyst review queue.'))
    } finally {
      setLoadingQueue(false)
    }
  }, [statusFilter, channelFilter, minRisk, activeSearch, activeWavesOnly])

  useEffect(() => {
    let cancelled = false
    const params = { limit: 50, offset: 0 }
    if (statusFilter !== 'all') params.status = statusFilter
    if (channelFilter !== 'all') params.channel = channelFilter
    if (minRisk > 0) params.min_risk = minRisk
    if (activeSearch.trim()) params.search = activeSearch.trim()
    if (activeWavesOnly) params.active_waves_only = true

    apiClient
      .get('/analyst/queue', { params })
      .then((response) => {
        if (cancelled) return
        setItems(response.data?.items || [])
        setTotal(response.data?.total ?? 0)
        setQueueError('')
      })
      .catch((err) => {
        if (cancelled) return
        setQueueError(extractApiError(err, 'Failed to load analyst review queue.'))
      })
      .finally(() => {
        if (!cancelled) {
          setLoadingQueue(false)
        }
      })

    return () => {
      cancelled = true
    }
  }, [statusFilter, channelFilter, minRisk, activeSearch, activeWavesOnly])

  const handleSelectReport = async (reportId) => {
    setSelectedId(reportId)
    setLoadingDetail(true)
    setDetailError('')
    setActionError('')
    setActionSuccess('')
    setNotes('')
    try {
      const response = await apiClient.get(`/reports/${reportId}`)
      setSelectedDetail(response.data)
    } catch (err) {
      setSelectedDetail(null)
      setDetailError(extractApiError(err, 'Failed to load report investigation details.'))
    } finally {
      setLoadingDetail(false)
    }
  }

  const handleSearchSubmit = (e) => {
    e.preventDefault()
    setLoadingQueue(true)
    setActiveSearch(searchInput.trim())
  }

  const handleTransition = async (targetStatus) => {
    if (!selectedDetail) return
    setActionError('')
    setActionSuccess('')

    const trimmedNotes = notes.trim()
    if (selectedDetail.status === 'Under Review' && !trimmedNotes) {
      setActionError(
        'Please enter investigation notes (or pick a quick template) before recording a final verdict.',
      )
      return
    }

    setTransitioning(true)
    try {
      const response = await apiClient.patch(`/reports/${selectedDetail.id}/status`, {
        new_status: targetStatus,
        notes: trimmedNotes || null,
      })
      setSelectedDetail(response.data)
      setNotes('')
      setActionSuccess(
        targetStatus === 'Under Review'
          ? `Report #${selectedDetail.id} claimed for review.`
          : targetStatus === 'Confirmed'
            ? `Report #${selectedDetail.id} confirmed and published to the public Community Feed.`
            : `Report #${selectedDetail.id} marked as False Positive.`,
      )
      await fetchQueue()
    } catch (err) {
      setActionError(extractApiError(err, 'Unable to update report status.'))
    } finally {
      setTransitioning(false)
    }
  }

  const kpis = useMemo(() => {
    let autoScored = 0
    let underReview = 0
    let activeWaveItems = 0
    let highRisk = 0
    for (const item of items) {
      if (item.status === 'Auto-scored') autoScored += 1
      if (item.status === 'Under Review') underReview += 1
      if (item.wave_cluster?.is_active_wave) activeWaveItems += 1
      if (Number(item.risk_score ?? 0) >= 70) highRisk += 1
    }
    return { autoScored, underReview, activeWaveItems, highRisk }
  }, [items])

  return (
    <div className="mx-auto max-w-7xl px-4 py-8 sm:px-6">
      {/* Header */}
      <div className="mb-5 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-baseline gap-3">
          <h1 className="text-xl font-semibold tracking-tight text-white">Analyst Queue</h1>
          <span className="font-mono text-xs tabular-nums text-zinc-400">{total} queued</span>
        </div>

        <button
          type="button"
          onClick={fetchQueue}
          disabled={loadingQueue}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700/80 bg-[#12161F]/80 px-3 py-1.5 text-xs font-medium text-zinc-200 transition-colors hover:border-slate-500 disabled:opacity-50"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loadingQueue ? 'animate-spin' : ''}`} />
          <span>Refresh</span>
        </button>
      </div>

      {/* Compact 4-Metric Hairline Strip */}
      <div className="glass-panel mb-5 grid grid-cols-2 divide-x divide-y divide-slate-800/80 overflow-hidden lg:grid-cols-4 lg:divide-y-0">
        <div className="px-4 py-3">
          <p className="text-[11px] text-zinc-400">Auto-scored</p>
          <p className="mt-1 font-mono text-xl font-semibold tabular-nums text-cyan-300">
            {kpis.autoScored}
          </p>
        </div>
        <div className="px-4 py-3">
          <p className="text-[11px] text-zinc-400">Under Review</p>
          <p className="mt-1 font-mono text-xl font-semibold tabular-nums text-amber-300">
            {kpis.underReview}
          </p>
        </div>
        <div className="px-4 py-3">
          <p className="text-[11px] text-zinc-400">Active Wave Items</p>
          <p className="mt-1 font-mono text-xl font-semibold tabular-nums text-amber-400">
            {kpis.activeWaveItems}
          </p>
        </div>
        <div className="px-4 py-3">
          <p className="text-[11px] text-zinc-400">High Risk (&ge; 70)</p>
          <p className="mt-1 font-mono text-xl font-semibold tabular-nums text-red-400">
            {kpis.highRisk}
          </p>
        </div>
      </div>

      {/* Single-Row Filter Bar */}
      <div className="glass-panel mb-5 flex flex-wrap items-center justify-between gap-2.5 px-3.5 py-2.5">
        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex rounded-lg border border-slate-800/80 bg-[#0B0E14]/80 p-0.5">
            {STATUS_FILTERS.map((st) => (
              <button
                key={st.id}
                type="button"
                onClick={() => {
                  setLoadingQueue(true)
                  setStatusFilter(st.id)
                }}
                className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors ${
                  statusFilter === st.id
                    ? 'border border-cyan-400/60 bg-cyan-400/10 text-cyan-300'
                    : 'border border-transparent text-zinc-400 hover:text-zinc-100'
                }`}
              >
                {st.label}
              </button>
            ))}
          </div>

          <div className="flex items-center gap-0.5 rounded-lg border border-slate-800/80 bg-[#0B0E14]/80 p-0.5">
            {CHANNEL_FILTERS.map((ch) => (
              <button
                key={ch.id}
                type="button"
                onClick={() => {
                  setLoadingQueue(true)
                  setChannelFilter(ch.id)
                }}
                className={`rounded-md px-2 py-1 text-[11px] font-medium transition-colors ${
                  channelFilter === ch.id
                    ? 'border border-cyan-400/60 bg-cyan-400/10 text-cyan-300'
                    : 'border border-transparent text-zinc-400 hover:text-zinc-100'
                }`}
              >
                {ch.label}
              </button>
            ))}
          </div>

          <div className="flex items-center gap-1 text-[11px]">
            <span className="text-zinc-500">Score:</span>
            {MIN_RISK_FILTERS.map((opt) => (
              <button
                key={opt.value}
                type="button"
                onClick={() => {
                  setLoadingQueue(true)
                  setMinRisk(opt.value)
                }}
                className={`rounded-md border px-2 py-1 font-mono tabular-nums transition-colors ${
                  minRisk === opt.value
                    ? 'border-cyan-400/60 bg-cyan-400/10 text-cyan-300'
                    : 'border-slate-700/70 bg-[#0B0E14]/80 text-zinc-400 hover:text-zinc-100'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={() => {
              setLoadingQueue(true)
              setActiveWavesOnly((prev) => !prev)
            }}
            className={`rounded-md border px-2.5 py-1 text-[11px] font-medium transition-colors ${
              activeWavesOnly
                ? 'border-amber-500/50 bg-amber-500/15 text-amber-300'
                : 'border-slate-700/70 bg-[#0B0E14]/80 text-zinc-300 hover:border-slate-500'
            }`}
          >
            Active Waves Only
          </button>
        </div>

        <form onSubmit={handleSearchSubmit} className="flex w-full items-center gap-1.5 sm:w-auto">
          <div className="relative flex-1 sm:w-60">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-zinc-500" />
            <input
              type="text"
              value={searchInput}
              onChange={(e) => setSearchInput(e.target.value)}
              placeholder="Search domain, VPA, or content..."
              className="w-full rounded-lg border border-slate-700/70 bg-[#0B0E14]/80 py-1.5 pl-8 pr-2.5 text-xs text-zinc-100 placeholder-zinc-500 transition-colors focus:border-cyan-400 focus:outline-none"
            />
          </div>
          <button
            type="submit"
            className="rounded-lg border border-slate-700/80 bg-[#12161F]/80 px-2.5 py-1.5 text-xs font-medium text-zinc-100 transition-colors hover:border-cyan-400/60 hover:text-cyan-300"
          >
            Search
          </button>
          {activeSearch && (
            <button
              type="button"
              onClick={() => {
                setSearchInput('')
                setLoadingQueue(true)
                setActiveSearch('')
              }}
              className="rounded-lg px-2 py-1.5 text-xs text-zinc-400 hover:text-zinc-100"
            >
              Clear
            </button>
          )}
        </form>
      </div>

      {queueError && (
        <div
          role="alert"
          className="mb-5 flex items-start gap-2 rounded-lg border border-red-500/35 bg-red-500/10 px-3 py-2.5 text-xs text-red-300"
        >
          <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-red-400" />
          <span>{queueError}</span>
        </div>
      )}

      {/* Master-Detail SOC Workspace */}
      <div className="grid gap-5 lg:grid-cols-[380px_1fr]">
        {/* Queue List */}
        <div className="glass-panel overflow-hidden">
          {loadingQueue ? (
            <div className="flex items-center justify-center py-14 text-xs text-zinc-400">
              <Loader2 className="mr-2 h-4 w-4 animate-spin text-cyan-400" />
              Loading triage queue...
            </div>
          ) : items.length === 0 ? (
            <div className="p-8 text-center">
              <p className="text-[13px] text-zinc-300">No queued reports match these filters.</p>
              <p className="mt-1 text-xs text-zinc-500">
                Confirmed and False Positive reports leave the active queue.
              </p>
            </div>
          ) : (
            <div className="divide-y divide-slate-800/80">
              {items.map((item) => {
                const Icon = CHANNEL_ICONS[item.channel] || Link2
                const score = Math.round(Number(item.risk_score ?? 0))
                const isSelected = selectedId === item.id
                const wave = item.wave_cluster

                return (
                  <button
                    key={item.id}
                    type="button"
                    data-testid="analyst-queue-item"
                    onClick={() => handleSelectReport(item.id)}
                    className={`w-full px-4 py-3 text-left transition-colors ${
                      isSelected ? 'bg-cyan-400/10' : 'hover:bg-slate-800/40'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="inline-flex items-center gap-1 font-mono text-[10px] uppercase text-zinc-300">
                          <Icon className="h-3 w-3 text-cyan-400" />
                          {CHANNEL_LABELS[item.channel] || item.channel}
                        </span>
                        <span
                          className={`rounded border px-1.5 py-0.5 text-[10px] font-medium ${
                            STATUS_BADGES[item.status] || STATUS_BADGES['Auto-scored']
                          }`}
                        >
                          {item.status}
                        </span>
                        <span className="font-mono text-[10px] tabular-nums text-zinc-500">
                          #{item.id}
                        </span>
                      </div>

                      <span
                        className={`shrink-0 font-mono text-xs font-semibold tabular-nums ${scoreToneClass(
                          score,
                        )}`}
                      >
                        {score}/100
                      </span>
                    </div>

                    <p className="mt-1.5 line-clamp-2 break-all font-mono text-xs text-zinc-100">
                      {item.content}
                    </p>

                    <div className="mt-1.5 flex flex-wrap items-center justify-between gap-2">
                      <span className="font-mono text-[10px] tabular-nums text-zinc-500">
                        {new Date(item.created_at).toLocaleString()}
                      </span>
                      {wave?.is_active_wave && (
                        <span className="rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 font-mono text-[10px] text-amber-300">
                          {wave.label}
                        </span>
                      )}
                    </div>
                  </button>
                )
              })}
            </div>
          )}
        </div>

        {/* Right Case Inspection & Sticky Verdict Controls */}
        <div className="space-y-4">
          {selectedId === null ? (
            <div className="glass-panel flex min-h-[300px] flex-col items-center justify-center p-8 text-center">
              <ClipboardCheck className="h-6 w-6 text-zinc-500" />
              <p className="mt-2.5 text-[13px] font-medium text-zinc-200">
                Select a queued report to inspect
              </p>
              <p className="mt-1 max-w-sm text-xs text-zinc-400">
                Review redirect hops, WHOIS metadata, threat signals, and wave clustering before
                recording a verdict.
              </p>
            </div>
          ) : loadingDetail ? (
            <div className="glass-panel flex min-h-[240px] items-center justify-center text-xs text-zinc-400">
              <Loader2 className="mr-2 h-4 w-4 animate-spin text-cyan-400" />
              Loading case #{selectedId}...
            </div>
          ) : detailError ? (
            <div
              role="alert"
              className="flex items-start gap-2 rounded-lg border border-red-500/35 bg-red-500/10 px-3 py-2.5 text-xs text-red-300"
            >
              <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-red-400" />
              <span>{detailError}</span>
            </div>
          ) : selectedDetail ? (
            <>
              {/* Active Wave Banner */}
              {selectedDetail.wave_cluster?.is_active_wave && (
                <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-amber-500/35 bg-amber-500/10 px-4 py-2.5 text-xs backdrop-blur-md">
                  <div className="text-amber-200">
                    <span className="font-semibold">{selectedDetail.wave_cluster.label}</span>
                    <span className="mx-2 text-amber-400/60">|</span>
                    <span className="uppercase text-amber-300/90">
                      {selectedDetail.wave_cluster.cluster_type}
                    </span>
                    <code className="ml-2 rounded border border-amber-500/30 bg-[#0B0E14]/80 px-1.5 py-0.5 text-amber-300">
                      {selectedDetail.wave_cluster.indicator}
                    </code>
                  </div>
                  {selectedDetail.wave_cluster.latest_seen_at && (
                    <span className="font-mono text-[11px] tabular-nums text-amber-300/80">
                      {new Date(selectedDetail.wave_cluster.latest_seen_at).toLocaleString()}
                    </span>
                  )}
                </div>
              )}

              {/* Sticky Verdict & Audit Panel */}
              <div className="glass-panel lg:sticky lg:top-[72px] lg:z-20">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/80 px-4 py-2.5">
                  <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-300">
                    Verdict &amp; Audit
                  </h2>
                  <span
                    className={`rounded border px-2 py-0.5 text-[11px] font-medium ${
                      STATUS_BADGES[selectedDetail.status] || STATUS_BADGES['Auto-scored']
                    }`}
                  >
                    {selectedDetail.status}
                  </span>
                </div>

                <div className="space-y-3 p-4">
                  {actionError && (
                    <div
                      role="alert"
                      className="flex items-start gap-2 rounded-lg border border-red-500/35 bg-red-500/10 px-3 py-2 text-xs text-red-300"
                    >
                      <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-red-400" />
                      <span>{actionError}</span>
                    </div>
                  )}

                  {actionSuccess && (
                    <div
                      data-testid="analyst-action-success"
                      className="flex items-start gap-2 rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-300"
                    >
                      <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" />
                      <span>{actionSuccess}</span>
                    </div>
                  )}

                  {selectedDetail.status === 'Auto-scored' ? (
                    <div className="space-y-2.5">
                      <input
                        type="text"
                        value={notes}
                        onChange={(e) => setNotes(e.target.value)}
                        maxLength={2000}
                        placeholder="Optional triage note before claiming..."
                        className="w-full rounded-lg border border-slate-700/70 bg-[#0B0E14]/80 px-3 py-2 text-xs text-zinc-100 placeholder-zinc-500 transition-colors focus:border-cyan-400 focus:outline-none"
                      />
                      <button
                        type="button"
                        disabled={transitioning}
                        onClick={() => handleTransition('Under Review')}
                        className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-400 px-3.5 py-1.5 text-xs font-semibold text-zinc-950 transition-colors hover:bg-cyan-300 disabled:opacity-60"
                      >
                        {transitioning && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                        <span>Claim for Review</span>
                      </button>
                    </div>
                  ) : selectedDetail.status === 'Under Review' ? (
                    <div className="space-y-2.5">
                      <div className="flex flex-wrap items-center gap-2 text-[11px]">
                        <span className="text-zinc-500">Templates:</span>
                        {QUICK_NOTE_TEMPLATES.map((tpl) => (
                          <button
                            key={tpl}
                            type="button"
                            onClick={() => setNotes(tpl)}
                            className="text-zinc-400 underline-offset-2 transition-colors hover:text-cyan-300 hover:underline"
                          >
                            {tpl}
                          </button>
                        ))}
                      </div>

                      <textarea
                        rows={2}
                        value={notes}
                        onChange={(e) => setNotes(e.target.value)}
                        maxLength={2000}
                        placeholder="Enter required audit notes explaining your decision..."
                        className="w-full rounded-lg border border-slate-700/70 bg-[#0B0E14]/80 px-3 py-2 text-xs text-zinc-100 placeholder-zinc-500 transition-colors focus:border-cyan-400 focus:outline-none"
                      />

                      <div className="flex flex-wrap items-center gap-2">
                        <button
                          type="button"
                          disabled={transitioning}
                          onClick={() => handleTransition('Confirmed')}
                          className="inline-flex items-center gap-1.5 rounded-lg border border-red-500/40 bg-red-500/15 px-3.5 py-1.5 text-xs font-medium text-red-200 transition-colors hover:bg-red-500/25 disabled:opacity-60"
                        >
                          {transitioning && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                          <span>Confirm Scam</span>
                        </button>

                        <button
                          type="button"
                          disabled={transitioning}
                          onClick={() => handleTransition('False Positive')}
                          className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-3.5 py-1.5 text-xs font-medium text-emerald-300 transition-colors hover:bg-emerald-500/20 disabled:opacity-60"
                        >
                          {transitioning && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                          <span>Mark False Positive</span>
                        </button>
                      </div>
                    </div>
                  ) : (
                    <p className="text-xs text-zinc-400">
                      Terminal state{' '}
                      <span className="font-medium text-zinc-100">{selectedDetail.status}</span> —
                      locked against further edits.
                    </p>
                  )}
                </div>
              </div>

              <RiskCard report={selectedDetail} />
            </>
          ) : null}
        </div>
      </div>
    </div>
  )
}
