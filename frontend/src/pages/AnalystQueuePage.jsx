import { useCallback, useEffect, useMemo, useState } from 'react'
import {
  AlertCircle,
  CheckCircle2,
  ClipboardCheck,
  Clock,
  Flame,
  Link2,
  Loader2,
  Mail,
  MessageSquare,
  QrCode,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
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
  { value: 0, label: 'All Scores' },
  { value: 40, label: '>= 40 Medium+' },
  { value: 70, label: '>= 70 High' },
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
  'Auto-scored': 'border-cyan-500/30 bg-cyan-500/10 text-cyan-300',
  'Under Review': 'border-amber-500/30 bg-amber-500/10 text-amber-300',
  Confirmed: 'border-rose-500/40 bg-rose-500/15 text-rose-300',
  'False Positive': 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300',
}

function scoreColorClass(score) {
  if (score >= 70) return 'border-rose-500/40 bg-rose-500/15 text-rose-300'
  if (score >= 30) return 'border-amber-500/40 bg-amber-500/15 text-amber-300'
  return 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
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
      setActionError('Please enter investigation notes (or pick a quick template) before recording a final verdict.')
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
      <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
        <div>
          <div className="inline-flex items-center gap-2 rounded-full border border-amber-500/30 bg-amber-500/10 px-3 py-1 text-xs font-semibold text-amber-300">
            <ClipboardCheck className="h-3.5 w-3.5" />
            <span>SOC Analyst Review Queue</span>
          </div>
          <h1 className="mt-3 text-2xl font-bold tracking-tight text-white sm:text-3xl">
            Triage Flagged Reports &amp; Scam Waves
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Inspect Risk Cards, detect coordinated waves, transition states, and record audit notes.
          </p>
        </div>

        <button
          type="button"
          onClick={fetchQueue}
          disabled={loadingQueue}
          className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900 px-3.5 py-2 text-xs font-semibold text-slate-200 transition hover:border-slate-500 hover:text-white disabled:opacity-50"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loadingQueue ? 'animate-spin' : ''}`} />
          <span>Refresh Queue ({total})</span>
        </button>
      </div>

      {/* Top KPI Bar */}
      <div className="mb-6 grid grid-cols-2 gap-3 lg:grid-cols-4">
        <div className="rounded-xl border border-slate-800 bg-slate-900/75 p-4">
          <p className="text-xs text-slate-400">Auto-scored (Pending Claim)</p>
          <p className="mt-1 text-2xl font-bold text-cyan-400">{kpis.autoScored}</p>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-900/75 p-4">
          <p className="text-xs text-slate-400">Under Review (In Progress)</p>
          <p className="mt-1 text-2xl font-bold text-amber-300">{kpis.underReview}</p>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-900/75 p-4">
          <p className="text-xs text-slate-400">Active Scam Waves</p>
          <p className="mt-1 flex items-center gap-1.5 text-2xl font-bold text-orange-400">
            <Flame className="h-5 w-5" />
            <span>{kpis.activeWaveItems}</span>
          </p>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-900/75 p-4">
          <p className="text-xs text-slate-400">High Risk (&ge; 70)</p>
          <p className="mt-1 text-2xl font-bold text-rose-400">{kpis.highRisk}</p>
        </div>
      </div>

      {/* Filter Controls */}
      <div className="mb-6 space-y-3 rounded-2xl border border-slate-800 bg-slate-900/75 p-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-1.5">
            {STATUS_FILTERS.map((st) => (
              <button
                key={st.id}
                type="button"
                onClick={() => {
                  setLoadingQueue(true)
                  setStatusFilter(st.id)
                }}
                className={`rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
                  statusFilter === st.id
                    ? 'bg-cyan-500 text-slate-950'
                    : 'bg-slate-950 text-slate-400 hover:text-white'
                }`}
              >
                {st.label}
              </button>
            ))}
          </div>

          <form onSubmit={handleSearchSubmit} className="flex w-full items-center gap-2 sm:w-auto">
            <div className="relative flex-1 sm:w-64">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
              <input
                type="text"
                value={searchInput}
                onChange={(e) => setSearchInput(e.target.value)}
                placeholder="Search domain, VPA, or content..."
                className="w-full rounded-lg border border-slate-700 bg-slate-950 py-1.5 pl-8 pr-3 text-xs text-white placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <button
              type="submit"
              className="rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-semibold text-slate-200 transition hover:border-cyan-500/50 hover:text-white"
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
                className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-400 hover:text-white"
              >
                Clear
              </button>
            )}
          </form>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-800 pt-3">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="mr-1 text-xs text-slate-500">Channel:</span>
            {CHANNEL_FILTERS.map((ch) => (
              <button
                key={ch.id}
                type="button"
                onClick={() => {
                  setLoadingQueue(true)
                  setChannelFilter(ch.id)
                }}
                className={`rounded-full border px-2.5 py-1 text-[11px] font-semibold transition ${
                  channelFilter === ch.id
                    ? 'border-cyan-400 bg-cyan-500/15 text-cyan-300'
                    : 'border-slate-700 bg-slate-950 text-slate-400 hover:text-white'
                }`}
              >
                {ch.label}
              </button>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="flex items-center gap-1.5">
              <span className="text-xs text-slate-500">Min Risk:</span>
              {MIN_RISK_FILTERS.map((opt) => (
                <button
                  key={opt.value}
                  type="button"
                  onClick={() => {
                    setLoadingQueue(true)
                    setMinRisk(opt.value)
                  }}
                  className={`rounded-lg border px-2.5 py-1 text-[11px] font-semibold transition ${
                    minRisk === opt.value
                      ? 'border-rose-400/60 bg-rose-500/15 text-rose-300'
                      : 'border-slate-700 bg-slate-950 text-slate-400 hover:text-white'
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
              className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1 text-[11px] font-semibold transition ${
                activeWavesOnly
                  ? 'border-amber-400 bg-amber-500/20 text-amber-200'
                  : 'border-slate-700 bg-slate-950 text-slate-300 hover:border-amber-500/40'
              }`}
            >
              <Flame className="h-3.5 w-3.5 text-amber-400" />
              <span>Active Waves Only</span>
            </button>
          </div>
        </div>
      </div>

      {queueError && (
        <div
          role="alert"
          className="mb-5 flex items-start gap-2.5 rounded-xl border border-rose-500/40 bg-rose-500/10 p-4 text-xs text-rose-200"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
          <span>{queueError}</span>
        </div>
      )}

      {/* Master-Detail Workspace */}
      <div className="grid gap-6 lg:grid-cols-[410px_1fr]">
        {/* Left Queue List */}
        <div className="space-y-2.5">
          {loadingQueue ? (
            <div className="flex items-center justify-center rounded-2xl border border-slate-800 bg-slate-900/60 py-16 text-sm text-slate-400">
              <Loader2 className="mr-2.5 h-5 w-5 animate-spin text-cyan-400" />
              Loading triage queue...
            </div>
          ) : items.length === 0 ? (
            <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-8 text-center">
              <p className="text-sm font-medium text-slate-300">
                No queued reports match your current filters.
              </p>
              <p className="mt-1 text-xs text-slate-500">
                Reports marked Confirmed or False Positive leave the active review queue.
              </p>
            </div>
          ) : (
            items.map((item) => {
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
                  className={`w-full rounded-xl border p-4 text-left transition ${
                    isSelected
                      ? 'border-cyan-500/70 bg-cyan-500/10 shadow-lg shadow-cyan-500/10'
                      : 'border-slate-800 bg-slate-900/75 hover:border-slate-700 hover:bg-slate-900'
                  }`}
                >
                  <div className="flex items-start justify-between gap-3">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="inline-flex items-center gap-1 rounded bg-slate-800 px-2 py-0.5 text-[11px] font-semibold uppercase text-slate-200">
                        <Icon className="h-3 w-3 text-cyan-400" />
                        {CHANNEL_LABELS[item.channel] || item.channel}
                      </span>
                      <span
                        className={`rounded-full border px-2 py-0.5 text-[11px] font-semibold ${
                          STATUS_BADGES[item.status] || STATUS_BADGES['Auto-scored']
                        }`}
                      >
                        {item.status}
                      </span>
                      <span className="text-[11px] text-slate-500">#{item.id}</span>
                    </div>

                    <span
                      className={`shrink-0 rounded-lg border px-2.5 py-1 text-xs font-bold ${scoreColorClass(
                        score,
                      )}`}
                    >
                      {score}/100
                    </span>
                  </div>

                  <p className="mt-2.5 line-clamp-2 break-all font-mono text-xs text-slate-200">
                    {item.content}
                  </p>

                  {wave?.is_active_wave && (
                    <div className="mt-2.5 flex flex-wrap items-center gap-1.5">
                      <span className="inline-flex items-center gap-1 rounded-full border border-amber-500/40 bg-amber-500/15 px-2.5 py-0.5 text-[11px] font-semibold text-amber-200">
                        <Flame className="h-3 w-3 text-amber-400" />
                        {wave.label}
                      </span>
                      <span className="max-w-[180px] truncate rounded bg-slate-800 px-2 py-0.5 font-mono text-[10px] text-slate-300">
                        {wave.indicator}
                      </span>
                    </div>
                  )}

                  <div className="mt-2.5 flex items-center gap-1 text-[11px] text-slate-500">
                    <Clock className="h-3 w-3" />
                    <span>{new Date(item.created_at).toLocaleString()}</span>
                  </div>
                </button>
              )
            })
          )}
        </div>

        {/* Right Case Inspection Panel */}
        <div className="space-y-5">
          {selectedId === null ? (
            <div className="flex min-h-[340px] flex-col items-center justify-center rounded-2xl border border-dashed border-slate-800 bg-slate-900/40 p-8 text-center">
              <ClipboardCheck className="h-9 w-9 text-slate-600" />
              <p className="mt-3 text-sm font-semibold text-slate-300">
                Select a report from the queue to inspect
              </p>
              <p className="mt-1 max-w-md text-xs text-slate-500">
                Review the full Explainable Risk Card, WHOIS enrichment, redirect unwrapping, and
                wave clustering before confirming or overriding the verdict.
              </p>
            </div>
          ) : loadingDetail ? (
            <div className="flex min-h-[260px] items-center justify-center rounded-2xl border border-slate-800 bg-slate-900/75 text-sm text-slate-300">
              <Loader2 className="mr-2.5 h-5 w-5 animate-spin text-cyan-400" />
              Loading full investigation case #{selectedId}...
            </div>
          ) : detailError ? (
            <div
              role="alert"
              className="flex items-start gap-2.5 rounded-xl border border-rose-500/40 bg-rose-500/10 p-4 text-xs text-rose-200"
            >
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
              <span>{detailError}</span>
            </div>
          ) : selectedDetail ? (
            <>
              {/* Active Wave Banner */}
              {selectedDetail.wave_cluster?.is_active_wave && (
                <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-amber-500/40 bg-gradient-to-r from-amber-500/15 to-rose-500/10 p-4">
                  <div className="flex items-start gap-3">
                    <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl border border-amber-500/30 bg-amber-500/20 text-amber-300">
                      <Flame className="h-5 w-5" />
                    </div>
                    <div>
                      <p className="text-sm font-bold text-amber-200">
                        {selectedDetail.wave_cluster.label}
                      </p>
                      <p className="mt-0.5 text-xs text-amber-100/80">
                        Clustered by{' '}
                        <span className="font-semibold uppercase">
                          {selectedDetail.wave_cluster.cluster_type}
                        </span>{' '}
                        on{' '}
                        <code className="rounded bg-slate-950/80 px-1.5 py-0.5 text-amber-300">
                          {selectedDetail.wave_cluster.indicator}
                        </code>
                      </p>
                    </div>
                  </div>
                  {selectedDetail.wave_cluster.latest_seen_at && (
                    <span className="text-[11px] text-amber-200/80">
                      Latest seen:{' '}
                      {new Date(selectedDetail.wave_cluster.latest_seen_at).toLocaleString()}
                    </span>
                  )}
                </div>
              )}

              {/* Analyst Verdict & Audit Panel */}
              <div className="rounded-2xl border border-slate-800 bg-slate-900/90 p-5 shadow-xl shadow-black/30">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
                  <h2 className="text-sm font-bold text-white">
                    Analyst Verdict &amp; Audit Controls
                  </h2>
                  <span
                    className={`rounded-full border px-2.5 py-0.5 text-xs font-semibold ${
                      STATUS_BADGES[selectedDetail.status] || STATUS_BADGES['Auto-scored']
                    }`}
                  >
                    Current: {selectedDetail.status}
                  </span>
                </div>

                {actionError && (
                  <div
                    role="alert"
                    className="mt-4 flex items-start gap-2 rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-200"
                  >
                    <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
                    <span>{actionError}</span>
                  </div>
                )}

                {actionSuccess && (
                  <div
                    data-testid="analyst-action-success"
                    className="mt-4 flex items-start gap-2 rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-3 text-xs text-emerald-200"
                  >
                    <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                    <span>{actionSuccess}</span>
                  </div>
                )}

                {selectedDetail.status === 'Auto-scored' ? (
                  <div className="mt-4 space-y-3">
                    <p className="text-xs text-slate-400">
                      Claim this report to lock it as <code className="text-amber-300">Under Review</code>{' '}
                      before confirming or marking False Positive.
                    </p>
                    <input
                      type="text"
                      value={notes}
                      onChange={(e) => setNotes(e.target.value)}
                      maxLength={2000}
                      placeholder="Optional initial triage note (e.g., Claimed for domain/QR verification)..."
                      className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2 text-xs text-white placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
                    />
                    <button
                      type="button"
                      disabled={transitioning}
                      onClick={() => handleTransition('Under Review')}
                      className="inline-flex items-center gap-2 rounded-xl bg-amber-400 px-4 py-2 text-xs font-bold text-slate-950 transition hover:bg-amber-300 disabled:opacity-60"
                    >
                      {transitioning ? (
                        <Loader2 className="h-3.5 w-3.5 animate-spin" />
                      ) : (
                        <ClipboardCheck className="h-3.5 w-3.5" />
                      )}
                      <span>Claim for Review</span>
                    </button>
                  </div>
                ) : selectedDetail.status === 'Under Review' ? (
                  <div className="mt-4 space-y-3">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="text-[11px] text-slate-400">Quick Notes:</span>
                      {QUICK_NOTE_TEMPLATES.map((tpl) => (
                        <button
                          key={tpl}
                          type="button"
                          onClick={() => setNotes(tpl)}
                          className="rounded-md border border-slate-700 bg-slate-950 px-2 py-1 text-[11px] text-slate-300 transition hover:border-cyan-500/40 hover:text-white"
                        >
                          {tpl}
                        </button>
                      ))}
                    </div>

                    <textarea
                      rows={3}
                      value={notes}
                      onChange={(e) => setNotes(e.target.value)}
                      maxLength={2000}
                      placeholder="Enter required audit notes explaining your decision..."
                      className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3.5 py-2.5 text-xs text-white placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
                    />

                    <div className="flex flex-wrap items-center gap-3">
                      <button
                        type="button"
                        disabled={transitioning}
                        onClick={() => handleTransition('Confirmed')}
                        className="inline-flex items-center gap-1.5 rounded-xl bg-rose-500 px-4 py-2 text-xs font-bold text-white transition hover:bg-rose-400 disabled:opacity-60"
                      >
                        {transitioning ? (
                          <Loader2 className="h-3.5 w-3.5 animate-spin" />
                        ) : (
                          <ShieldAlert className="h-3.5 w-3.5" />
                        )}
                        <span>Confirm Scam (Publish to Feed)</span>
                      </button>

                      <button
                        type="button"
                        disabled={transitioning}
                        onClick={() => handleTransition('False Positive')}
                        className="inline-flex items-center gap-1.5 rounded-xl border border-emerald-500/40 bg-emerald-500/15 px-4 py-2 text-xs font-bold text-emerald-300 transition hover:bg-emerald-500/25 disabled:opacity-60"
                      >
                        {transitioning ? (
                          <Loader2 className="h-3.5 w-3.5 animate-spin" />
                        ) : (
                          <ShieldCheck className="h-3.5 w-3.5" />
                        )}
                        <span>Mark False Positive</span>
                      </button>
                    </div>
                  </div>
                ) : (
                  <div className="mt-4 flex items-center gap-2 rounded-xl border border-slate-800 bg-slate-950/70 px-3.5 py-2.5 text-xs text-slate-300">
                    <ShieldX className="h-4 w-4 text-slate-400" />
                    <span>
                      Report is in terminal state <strong>{selectedDetail.status}</strong> and locked
                      against further edits.
                    </span>
                  </div>
                )}
              </div>

              <RiskCard report={selectedDetail} />
            </>
          ) : null}
        </div>
      </div>
    </div>
  )
}
