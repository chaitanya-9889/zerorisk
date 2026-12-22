import { useEffect, useMemo, useState } from 'react'
import {
  AlertCircle,
  Link2,
  Loader2,
  Mail,
  MessageSquare,
  QrCode,
  RefreshCw,
  Search,
} from 'lucide-react'
import { Link } from 'react-router-dom'
import apiClient, { extractApiError } from '../api/client'
import RiskCard from '../components/RiskCard'

const CHANNEL_FILTERS = [
  { id: 'all', label: 'All' },
  { id: 'url', label: 'URL' },
  { id: 'sms', label: 'SMS' },
  { id: 'email', label: 'Email' },
  { id: 'image', label: 'Image / QR' },
]

const STATUS_FILTERS = ['All', 'Auto-scored', 'Under Review', 'Confirmed', 'False Positive']

const STATUS_STYLES = {
  Submitted: 'border-slate-700/80 bg-slate-900/70 text-zinc-300',
  'Auto-scored': 'border-cyan-500/30 bg-cyan-500/15 text-cyan-300',
  'Under Review': 'border-amber-500/30 bg-amber-500/10 text-amber-300',
  Confirmed: 'border-red-500/30 bg-red-500/10 text-red-300',
  'False Positive': 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300',
}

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

function scoreToneClass(score) {
  if (score >= 70) return 'text-red-400'
  if (score >= 30) return 'text-amber-400'
  return 'text-emerald-400'
}

function fetchMyReportsRequest() {
  return apiClient.get('/reports/my', {
    params: { limit: 50, offset: 0 },
  })
}

export default function MyReportsPage() {
  const [reports, setReports] = useState([])
  const [total, setTotal] = useState(0)
  const [loadingList, setLoadingList] = useState(true)
  const [listError, setListError] = useState('')

  const [channelFilter, setChannelFilter] = useState('all')
  const [statusFilter, setStatusFilter] = useState('All')
  const [searchQuery, setSearchQuery] = useState('')

  const [selectedId, setSelectedId] = useState(null)
  const [selectedDetail, setSelectedDetail] = useState(null)
  const [loadingDetail, setLoadingDetail] = useState(false)
  const [detailError, setDetailError] = useState('')

  useEffect(() => {
    let cancelled = false
    fetchMyReportsRequest()
      .then((response) => {
        if (cancelled) return
        setReports(response.data?.items || [])
        setTotal(response.data?.total ?? 0)
        setListError('')
      })
      .catch((err) => {
        if (cancelled) return
        setListError(extractApiError(err, 'Failed to load your submitted reports.'))
      })
      .finally(() => {
        if (!cancelled) {
          setLoadingList(false)
        }
      })
    return () => {
      cancelled = true
    }
  }, [])

  const handleRefresh = async () => {
    setLoadingList(true)
    setListError('')
    try {
      const response = await fetchMyReportsRequest()
      setReports(response.data?.items || [])
      setTotal(response.data?.total ?? 0)
    } catch (err) {
      setListError(extractApiError(err, 'Failed to load your submitted reports.'))
    } finally {
      setLoadingList(false)
    }
  }

  const handleSelectReport = async (reportId) => {
    setSelectedId(reportId)
    setLoadingDetail(true)
    setDetailError('')
    try {
      const response = await apiClient.get(`/reports/${reportId}`)
      setSelectedDetail(response.data)
    } catch (err) {
      setSelectedDetail(null)
      setDetailError(extractApiError(err, 'Unable to load report details.'))
    } finally {
      setLoadingDetail(false)
    }
  }

  const filteredReports = useMemo(() => {
    const query = searchQuery.trim().toLowerCase()
    return reports.filter((item) => {
      if (channelFilter !== 'all' && item.channel !== channelFilter) return false
      if (statusFilter !== 'All' && item.status !== statusFilter) return false
      if (query && !item.content.toLowerCase().includes(query)) return false
      return true
    })
  }, [reports, channelFilter, statusFilter, searchQuery])

  return (
    <div className="mx-auto max-w-7xl px-4 py-8 sm:px-6">
      {/* Header */}
      <div className="mb-5 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-baseline gap-3">
          <h1 className="text-xl font-semibold tracking-tight text-white">My Reports</h1>
          <span className="font-mono text-xs tabular-nums text-zinc-400">{total} total</span>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={handleRefresh}
            disabled={loadingList}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700/80 bg-[#12161F]/80 px-3 py-1.5 text-xs font-medium text-zinc-200 transition-colors hover:border-slate-500 disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loadingList ? 'animate-spin' : ''}`} />
            <span>Refresh</span>
          </button>
          <Link
            to="/scan"
            className="rounded-lg bg-cyan-400 px-3 py-1.5 text-xs font-semibold text-zinc-950 transition-colors hover:bg-cyan-300"
          >
            New Scan
          </Link>
        </div>
      </div>

      {/* Filter Bar */}
      <div className="glass-panel mb-5 flex flex-wrap items-center justify-between gap-3 px-3.5 py-2.5">
        <div className="flex flex-wrap items-center gap-3">
          <div className="inline-flex rounded-lg border border-slate-800/80 bg-[#0B0E14]/80 p-0.5">
            {CHANNEL_FILTERS.map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => setChannelFilter(item.id)}
                className={`rounded-md px-2.5 py-1 text-xs font-medium transition-colors ${
                  channelFilter === item.id
                    ? 'border border-cyan-400/60 bg-cyan-400/10 text-cyan-300'
                    : 'border border-transparent text-zinc-400 hover:text-zinc-100'
                }`}
              >
                {item.label}
              </button>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-1">
            {STATUS_FILTERS.map((st) => (
              <button
                key={st}
                type="button"
                onClick={() => setStatusFilter(st)}
                className={`rounded-md px-2 py-1 text-[11px] font-medium transition-colors ${
                  statusFilter === st
                    ? 'border border-cyan-400/60 bg-cyan-400/10 text-cyan-300'
                    : 'border border-transparent text-zinc-400 hover:text-zinc-100'
                }`}
              >
                {st}
              </button>
            ))}
          </div>
        </div>

        <div className="relative w-full sm:w-64">
          <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-zinc-500" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Filter by URL or text..."
            className="w-full rounded-lg border border-slate-700/70 bg-[#0B0E14]/80 py-1.5 pl-8 pr-3 text-xs text-zinc-100 placeholder-zinc-500 transition-colors focus:border-cyan-400 focus:outline-none"
          />
        </div>
      </div>

      {listError && (
        <div
          role="alert"
          className="mb-5 flex items-start gap-2 rounded-lg border border-red-500/35 bg-red-500/10 px-3 py-2.5 text-xs text-red-300"
        >
          <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-red-400" />
          <span>{listError}</span>
        </div>
      )}

      {/* Master-Detail Layout */}
      <div className="grid gap-5 lg:grid-cols-[400px_1fr]">
        <div className="glass-panel overflow-hidden">
          {loadingList ? (
            <div className="flex items-center justify-center py-14 text-xs text-zinc-400">
              <Loader2 className="mr-2 h-4 w-4 animate-spin text-cyan-400" />
              Loading reports...
            </div>
          ) : filteredReports.length === 0 ? (
            <div className="p-8 text-center">
              <p className="text-[13px] text-zinc-300">
                {reports.length === 0
                  ? 'No reports submitted yet.'
                  : 'No reports match the active filters.'}
              </p>
              {reports.length === 0 && (
                <Link
                  to="/scan"
                  className="mt-3 inline-flex rounded-lg bg-cyan-400 px-3 py-1.5 text-xs font-semibold text-zinc-950 transition-colors hover:bg-cyan-300"
                >
                  Run first scan
                </Link>
              )}
            </div>
          ) : (
            <div className="divide-y divide-slate-800/80">
              {filteredReports.map((item) => {
                const Icon = CHANNEL_ICONS[item.channel] || Link2
                const score = Math.round(Number(item.risk_score ?? 0))
                const isSelected = selectedId === item.id

                return (
                  <button
                    key={item.id}
                    type="button"
                    data-testid="my-report-item"
                    onClick={() => handleSelectReport(item.id)}
                    className={`flex w-full items-start justify-between gap-3 px-4 py-3 text-left transition-colors ${
                      isSelected ? 'bg-cyan-400/10' : 'hover:bg-slate-800/40'
                    }`}
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="inline-flex items-center gap-1 font-mono text-[10px] uppercase text-zinc-300">
                          <Icon className="h-3 w-3 text-cyan-400" />
                          {CHANNEL_LABELS[item.channel] || item.channel}
                        </span>
                        <span
                          className={`rounded border px-1.5 py-0.5 text-[10px] font-medium ${
                            STATUS_STYLES[item.status] || STATUS_STYLES.Submitted
                          }`}
                        >
                          {item.status}
                        </span>
                        <span className="font-mono text-[10px] tabular-nums text-zinc-500">
                          #{item.id}
                        </span>
                      </div>
                      <p className="mt-1.5 truncate font-mono text-xs text-zinc-100">
                        {item.content}
                      </p>
                      <p className="mt-1 font-mono text-[10px] tabular-nums text-zinc-500">
                        {new Date(item.created_at).toLocaleString()}
                      </p>
                    </div>

                    <span
                      className={`shrink-0 font-mono text-sm font-semibold tabular-nums ${scoreToneClass(
                        score,
                      )}`}
                    >
                      {score}
                    </span>
                  </button>
                )
              })}
            </div>
          )}
        </div>

        <div aria-label="Selected Report Details">
          {selectedId === null ? (
            <div className="glass-panel flex min-h-[260px] items-center justify-center px-6 text-center text-xs text-zinc-400">
              Select a report to inspect its verdict, WHOIS metadata, and signals.
            </div>
          ) : loadingDetail ? (
            <div className="glass-panel flex min-h-[220px] items-center justify-center text-xs text-zinc-400">
              <Loader2 className="mr-2 h-4 w-4 animate-spin text-cyan-400" />
              Loading report #{selectedId}...
            </div>
          ) : detailError ? (
            <div
              role="alert"
              className="flex items-start gap-2 rounded-lg border border-red-500/35 bg-red-500/10 px-3 py-2.5 text-xs text-red-300"
            >
              <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-red-400" />
              <span>{detailError}</span>
            </div>
          ) : (
            <RiskCard
              report={selectedDetail}
              onClose={() => {
                setSelectedId(null)
                setSelectedDetail(null)
              }}
            />
          )}
        </div>
      </div>
    </div>
  )
}
