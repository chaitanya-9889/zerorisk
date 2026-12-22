import { useEffect, useMemo, useRef, useState } from 'react'
import {
  AlertCircle,
  Check,
  Clock,
  FileImage,
  Link2,
  Loader2,
  Mail,
  MessageSquare,
  QrCode,
  Shield,
  Upload,
  X,
} from 'lucide-react'
import apiClient, { extractApiError } from '../api/client'
import RiskCard from '../components/RiskCard'

const ALLOWED_IMAGE_TYPES = ['image/png', 'image/jpeg', 'image/webp']
const MAX_IMAGE_BYTES = 5 * 1024 * 1024

const PIPELINE_STEPS = [
  'Lexical ML & PSL Calibration',
  'Redirect Hops & WHOIS Lookup',
  'Threat Feeds & Gemini Verification',
]

const SHORTENER_HOSTS = new Set([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'cutt.ly',
  'rb.gy',
  'is.gd',
  'rebrand.ly',
  'shorturl.at',
  'ow.ly',
  'buff.ly',
  'goo.gl',
  'lnkd.in',
])

const HIGH_ABUSE_TLDS = new Set([
  'tk',
  'ml',
  'ga',
  'cf',
  'gq',
  'xyz',
  'top',
  'click',
  'loan',
  'cc',
  'to',
  'sx',
  'bz',
  'lol',
  'lat',
  'icu',
  'vip',
  'buzz',
  'cfd',
  'sbs',
  'stream',
  'watch',
])

const CHANNELS = [
  {
    id: 'url',
    label: 'URL',
    icon: Link2,
    placeholder: 'https://example.com/login',
  },
  {
    id: 'sms',
    label: 'SMS',
    icon: MessageSquare,
    placeholder: 'Paste suspicious SMS message body...',
  },
  {
    id: 'email',
    label: 'Email',
    icon: Mail,
    placeholder: 'Paste suspicious email subject and body...',
  },
  {
    id: 'image',
    label: 'Image / QR',
    icon: QrCode,
    placeholder: '',
  },
]

function formatFileSize(bytes) {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B'
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`
}

function formatRelativeTime(isoValue, nowMs) {
  if (!isoValue) return ''
  const ts = new Date(isoValue).getTime()
  if (Number.isNaN(ts)) return ''
  const diffSec = Math.max(0, Math.floor((nowMs - ts) / 1000))
  if (diffSec < 60) return 'Just now'
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`
  return `${Math.floor(diffSec / 86400)}d ago`
}

function scoreBadgeClass(score) {
  if (score >= 70) return 'border-red-500/35 bg-red-500/15 text-red-300'
  if (score >= 30) return 'border-amber-500/35 bg-amber-500/15 text-amber-300'
  return 'border-emerald-500/35 bg-emerald-500/15 text-emerald-300'
}

function getChannelIcon(channelId) {
  if (channelId === 'sms') return MessageSquare
  if (channelId === 'email') return Mail
  if (channelId === 'image') return QrCode
  return Link2
}

function computePreflightChips(channel, rawContent) {
  const cleaned = rawContent.trim()
  if (!cleaned || channel === 'image') return []

  if (channel === 'url') {
    const chips = []
    const parseable = /^[a-z][a-z0-9+.-]*:\/\//i.test(cleaned) ? cleaned : `https://${cleaned}`
    try {
      const parsed = new URL(parseable)
      const isHttps = parsed.protocol === 'https:'
      chips.push({
        key: 'proto',
        label: isHttps ? 'HTTPS' : 'HTTP',
        tone: isHttps
          ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-300'
          : 'border-amber-500/35 bg-amber-500/10 text-amber-300',
      })

      const host = parsed.hostname.toLowerCase().replace(/^www\./, '')
      if (host.includes('xn--')) {
        chips.push({
          key: 'punycode',
          label: 'Punycode (xn--)',
          tone: 'border-amber-500/35 bg-amber-500/10 text-amber-300',
        })
      }
      if (SHORTENER_HOSTS.has(host)) {
        chips.push({
          key: 'shortener',
          label: 'URL Shortener',
          tone: 'border-amber-500/35 bg-amber-500/10 text-amber-300',
        })
      }
      const tld = host.includes('.') ? host.split('.').pop() : ''
      if (tld && HIGH_ABUSE_TLDS.has(tld)) {
        chips.push({
          key: 'tld',
          label: `High-Abuse TLD (.${tld})`,
          tone: 'border-amber-500/35 bg-amber-500/10 text-amber-300',
        })
      }
    } catch {
      return []
    }
    return chips
  }

  const chips = [
    {
      key: 'chars',
      label: `${cleaned.length} chars`,
      tone: 'border-slate-700/80 bg-[#0B0E14]/70 text-zinc-400',
    },
  ]
  if (/https?:\/\/\S+/i.test(cleaned)) {
    chips.push({
      key: 'has-url',
      label: 'Contains URL',
      tone: 'border-cyan-500/30 bg-cyan-500/10 text-cyan-300',
    })
  }
  if (/\b(urgent|immediately|otp|pin|kyc|suspended|blocked|verify now|expire)\b/i.test(cleaned)) {
    chips.push({
      key: 'urgency',
      label: 'Urgency / OTP Pattern',
      tone: 'border-amber-500/35 bg-amber-500/10 text-amber-300',
    })
  }
  return chips
}

export default function ScanPage() {
  const [channel, setChannel] = useState('url')
  const [content, setContent] = useState('')
  const [selectedFile, setSelectedFile] = useState(null)
  const [previewUrl, setPreviewUrl] = useState('')
  const [contextNote, setContextNote] = useState('')
  const [redactMode, setRedactMode] = useState(false)
  const [redactionRects, setRedactionRects] = useState([])
  const [draftRect, setDraftRect] = useState(null)
  const [loadedImageEl, setLoadedImageEl] = useState(null)
  const [isDragging, setIsDragging] = useState(false)
  const [pastedUrlHint, setPastedUrlHint] = useState('')

  const [submitting, setSubmitting] = useState(false)
  const [pipelineStep, setPipelineStep] = useState(0)
  const [error, setError] = useState('')

  const [latestReport, setLatestReport] = useState(null)
  const [recentScans, setRecentScans] = useState([])
  const [loadingRecent, setLoadingRecent] = useState(true)
  const [loadingReportId, setLoadingReportId] = useState(null)
  const [nowMs, setNowMs] = useState(() => Date.now())

  const fileInputRef = useRef(null)
  const redactCanvasRef = useRef(null)
  const dragStartRef = useRef(null)
  const activeChannel = CHANNELS.find((item) => item.id === channel) || CHANNELS[0]

  useEffect(() => {
    let cancelled = false
    apiClient
      .get('/reports/my', { params: { limit: 4, offset: 0 } })
      .then((res) => {
        if (!cancelled) {
          setRecentScans((res.data?.items || []).slice(0, 4))
          setNowMs(Date.now())
        }
      })
      .catch(() => {
        // Keep quick-tray quietly empty if initial fetch fails.
      })
      .finally(() => {
        if (!cancelled) {
          setLoadingRecent(false)
        }
      })
    return () => {
      cancelled = true
    }
  }, [])

  useEffect(() => {
    if (!previewUrl) {
      return undefined
    }
    let cancelled = false
    const img = new Image()
    img.onload = () => {
      if (!cancelled) {
        setLoadedImageEl(img)
      }
    }
    img.src = previewUrl
    return () => {
      cancelled = true
      URL.revokeObjectURL(previewUrl)
    }
  }, [previewUrl])

  useEffect(() => {
    const canvas = redactCanvasRef.current
    if (!canvas || !loadedImageEl) return
    const width = loadedImageEl.naturalWidth || 640
    const height = loadedImageEl.naturalHeight || 480
    if (canvas.width !== width || canvas.height !== height) {
      canvas.width = width
      canvas.height = height
    }
    const ctx = canvas.getContext('2d')
    if (!ctx) return
    ctx.clearRect(0, 0, width, height)
    ctx.drawImage(loadedImageEl, 0, 0, width, height)
    ctx.fillStyle = '#000000'
    for (const r of redactionRects) {
      ctx.fillRect(r.x * width, r.y * height, r.w * width, r.h * height)
    }
    if (draftRect) {
      ctx.fillStyle = 'rgba(0, 0, 0, 0.85)'
      ctx.fillRect(
        draftRect.x * width,
        draftRect.y * height,
        draftRect.w * width,
        draftRect.h * height,
      )
      ctx.strokeStyle = '#22d3ee'
      ctx.lineWidth = Math.max(2, Math.round(Math.max(width, height) / 300))
      ctx.strokeRect(
        draftRect.x * width,
        draftRect.y * height,
        draftRect.w * width,
        draftRect.h * height,
      )
    }
  }, [loadedImageEl, redactionRects, draftRect, redactMode])

  useEffect(() => {
    if (!submitting) return undefined
    const t1 = window.setTimeout(() => setPipelineStep(1), 650)
    const t2 = window.setTimeout(() => setPipelineStep(2), 1400)
    return () => {
      window.clearTimeout(t1)
      window.clearTimeout(t2)
    }
  }, [submitting])

  const preflightChips = useMemo(
    () => computePreflightChips(channel, content),
    [channel, content],
  )

  const clearSelectedFile = () => {
    if (previewUrl) {
      URL.revokeObjectURL(previewUrl)
    }
    setSelectedFile(null)
    setPreviewUrl('')
    setLoadedImageEl(null)
    setRedactMode(false)
    setRedactionRects([])
    setDraftRect(null)
    dragStartRef.current = null
    if (fileInputRef.current) {
      fileInputRef.current.value = ''
    }
  }

  const handleSelectImageFile = (file) => {
    if (!file) return
    setError('')
    const mime = (file.type || '').toLowerCase()
    if (!ALLOWED_IMAGE_TYPES.includes(mime)) {
      clearSelectedFile()
      setError('Unsupported file type. Please choose a PNG, JPEG, or WEBP image.')
      return
    }
    if (file.size > MAX_IMAGE_BYTES) {
      clearSelectedFile()
      setError('Image exceeds the 5 MB maximum upload size.')
      return
    }
    if (previewUrl) {
      URL.revokeObjectURL(previewUrl)
    }
    setSelectedFile(file)
    setPreviewUrl(URL.createObjectURL(file))
    setLoadedImageEl(null)
    setRedactMode(false)
    setRedactionRects([])
    setDraftRect(null)
    dragStartRef.current = null
  }

  const getNormalizedPointer = (e) => {
    const canvas = redactCanvasRef.current
    if (!canvas) return null
    const bounds = canvas.getBoundingClientRect()
    if (bounds.width <= 0 || bounds.height <= 0) return null
    return {
      x: Math.max(0, Math.min(1, (e.clientX - bounds.left) / bounds.width)),
      y: Math.max(0, Math.min(1, (e.clientY - bounds.top) / bounds.height)),
    }
  }

  const normalizeRect = (start, curr) => ({
    x: Math.min(start.x, curr.x),
    y: Math.min(start.y, curr.y),
    w: Math.abs(curr.x - start.x),
    h: Math.abs(curr.y - start.y),
  })

  const handleRedactPointerDown = (e) => {
    if (!redactMode) return
    const pt = getNormalizedPointer(e)
    if (!pt) return
    e.currentTarget.setPointerCapture?.(e.pointerId)
    dragStartRef.current = pt
    setDraftRect({ x: pt.x, y: pt.y, w: 0, h: 0 })
  }

  const handleRedactPointerMove = (e) => {
    if (!redactMode || !dragStartRef.current) return
    const pt = getNormalizedPointer(e)
    if (!pt) return
    setDraftRect(normalizeRect(dragStartRef.current, pt))
  }

  const handleRedactPointerUp = (e) => {
    if (!redactMode || !dragStartRef.current) return
    const pt = getNormalizedPointer(e)
    const start = dragStartRef.current
    dragStartRef.current = null
    setDraftRect(null)
    if (!pt) return
    const rect = normalizeRect(start, pt)
    if (rect.w >= 0.01 && rect.h >= 0.01) {
      setRedactionRects((prev) => [...prev, rect])
    }
  }

  const exportRedactedImageBlob = async () => {
    if (!loadedImageEl || redactionRects.length === 0) return selectedFile
    const offscreen = document.createElement('canvas')
    const width = loadedImageEl.naturalWidth || 640
    const height = loadedImageEl.naturalHeight || 480
    offscreen.width = width
    offscreen.height = height
    const ctx = offscreen.getContext('2d')
    if (!ctx) return selectedFile
    ctx.drawImage(loadedImageEl, 0, 0, width, height)
    ctx.fillStyle = '#000000'
    for (const r of redactionRects) {
      ctx.fillRect(r.x * width, r.y * height, r.w * width, r.h * height)
    }
    const targetMime = ALLOWED_IMAGE_TYPES.includes((selectedFile?.type || '').toLowerCase())
      ? selectedFile.type.toLowerCase()
      : 'image/png'
    return new Promise((resolve) => {
      offscreen.toBlob(
        (blob) => {
          if (!blob) {
            resolve(selectedFile)
            return
          }
          const filename = selectedFile?.name || 'redacted-upload.png'
          resolve(new File([blob], filename, { type: targetMime }))
        },
        targetMime,
        0.92,
      )
    })
  }

  const handleChannelChange = (nextChannel) => {
    setChannel(nextChannel)
    setError('')
    setPastedUrlHint('')
  }

  const handleDeepScanUrl = (extractedUrl) => {
    setChannel('url')
    setContent(extractedUrl)
    setError('')
    setPastedUrlHint('')
    window.scrollTo({ top: 0, behavior: 'smooth' })
  }

  const handleFormPaste = (e) => {
    const items = e.clipboardData?.items || []
    for (let i = 0; i < items.length; i += 1) {
      const item = items[i]
      if (item.kind === 'file' && ALLOWED_IMAGE_TYPES.includes((item.type || '').toLowerCase())) {
        const pastedFile = item.getAsFile()
        if (pastedFile) {
          e.preventDefault()
          setChannel('image')
          setPastedUrlHint('')
          handleSelectImageFile(pastedFile)
          return
        }
      }
    }

    if (channel === 'sms') {
      const pastedText = (e.clipboardData?.getData('text') || '').trim()
      const urlMatch = pastedText.match(/https?:\/\/[^\s]+/i)
      if (urlMatch) {
        setPastedUrlHint(urlMatch[0])
      }
    }
  }

  const prependRecentScan = (report) => {
    setNowMs(Date.now())
    setRecentScans((prev) => {
      const deduped = prev.filter((item) => item.id !== report.id)
      return [report, ...deduped].slice(0, 4)
    })
  }

  const submitScan = async () => {
    if (submitting) return
    setError('')

    if (channel === 'image') {
      if (!selectedFile) {
        setError('Please upload a PNG, JPEG, or WEBP screenshot or QR code to analyze.')
        return
      }
      setPipelineStep(0)
      setSubmitting(true)
      try {
        const uploadFile =
          redactionRects.length > 0 ? await exportRedactedImageBlob() : selectedFile
        const formData = new FormData()
        formData.append('file', uploadFile)
        if (contextNote.trim()) {
          formData.append('context_note', contextNote.trim())
        }
        const response = await apiClient.post('/reports/submit-image', formData, {
          timeout: 25000,
        })
        setLatestReport(response.data)
        prependRecentScan(response.data)
      } catch (err) {
        setError(extractApiError(err, 'Failed to analyze image/QR upload. Please try again.'))
      } finally {
        setSubmitting(false)
        setPipelineStep(0)
      }
      return
    }

    const cleaned = content.trim()
    if (!cleaned) {
      setError(`Please enter a ${activeChannel.label} to analyze.`)
      return
    }

    setPipelineStep(0)
    setSubmitting(true)
    try {
      const response = await apiClient.post('/reports/submit', {
        channel,
        content: cleaned,
      })
      setLatestReport(response.data)
      prependRecentScan(response.data)
      setPastedUrlHint('')
    } catch (err) {
      setError(extractApiError(err, 'Failed to analyze submission. Please try again.'))
    } finally {
      setSubmitting(false)
      setPipelineStep(0)
    }
  }

  const handleSubmit = (e) => {
    e.preventDefault()
    submitScan()
  }

  const handleKeyDown = (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
      e.preventDefault()
      submitScan()
    }
  }

  const handleSelectRecent = async (reportId) => {
    setError('')
    setLoadingReportId(reportId)
    try {
      const response = await apiClient.get(`/reports/${reportId}`)
      setLatestReport(response.data)
    } catch (err) {
      setError(extractApiError(err, 'Unable to load selected scan report.'))
    } finally {
      setLoadingReportId(null)
    }
  }

  return (
    <div className="mx-auto max-w-7xl px-4 py-8 sm:px-6">
      {/* Top Page Header Row */}
      <div className="mb-6">
        <h1 className="text-2xl font-bold tracking-tight text-white">Threat Scanner</h1>
      </div>

      {/* Two-Column Split Dashboard */}
      <div className="grid grid-cols-1 items-stretch gap-6 lg:grid-cols-12">
        {/* Left Column: Submit Card + Recent Scans Tray */}
        <div className="flex flex-col gap-5 self-start lg:col-span-5 lg:self-start">
          {/* Submit Threat to Scan Card */}
          <div className="flex flex-col overflow-hidden rounded-2xl border border-slate-700/50 bg-[#12161F]/45 shadow-[0_8px_32px_rgba(0,0,0,0.45)] backdrop-blur-sm">
            {/* Card Header */}
            <div className="flex items-center gap-3 border-b border-slate-800/80 px-5 py-4">
              <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-cyan-500/30 bg-cyan-500/10 text-cyan-400">
                <Shield className="h-4 w-4" />
              </div>
              <div>
                <h2 className="text-sm font-semibold text-white">Submit Threat to Scan</h2>
                <p className="text-xs text-slate-400">
                  Analyze URLs, SMS, emails, or images in real time
                </p>
              </div>
            </div>

            {/* Channel Tabs */}
            <div className="grid grid-cols-4 border-b border-slate-800/80 px-2">
              {CHANNELS.map((item) => {
                const Icon = item.icon
                const isSelected = channel === item.id
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => handleChannelChange(item.id)}
                    className={`inline-flex items-center justify-center gap-1.5 border-b-2 px-2 py-2.5 text-xs font-medium transition-colors ${
                      isSelected
                        ? 'border-cyan-400 text-cyan-300'
                        : 'border-transparent text-zinc-400 hover:text-zinc-100'
                    }`}
                  >
                    <Icon className="h-3.5 w-3.5 shrink-0" />
                    <span className="truncate">{item.label}</span>
                  </button>
                )
              })}
            </div>

            <form
              onSubmit={handleSubmit}
              onPaste={handleFormPaste}
              onKeyDown={handleKeyDown}
              className="flex flex-col gap-4 p-5"
            >
              <div className="space-y-4">
              {error && (
                <div
                  role="alert"
                  className="flex items-start gap-2 rounded-lg border border-red-500/35 bg-red-500/10 px-3 py-2.5 text-xs text-red-300"
                >
                  <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-red-400" />
                  <span>{error}</span>
                </div>
              )}

              {/* Smart Input Area */}
              {channel === 'url' ? (
                <div className="flex items-center gap-2 rounded-xl border border-slate-700/70 bg-[#0B0E14]/70 px-3.5 py-2.5 transition-colors focus-within:border-cyan-400">
                  <label htmlFor="scan-url-input" className="sr-only">
                    URL to analyze
                  </label>
                  <input
                    id="scan-url-input"
                    type="text"
                    value={content}
                    onChange={(e) => setContent(e.target.value)}
                    placeholder={activeChannel.placeholder}
                    className="w-full bg-transparent font-mono text-[13px] text-zinc-100 placeholder-zinc-500 focus:outline-none"
                  />
                  {content && (
                    <button
                      type="button"
                      onClick={() => setContent('')}
                      aria-label="Clear URL input"
                      className="shrink-0 rounded p-0.5 text-zinc-500 transition-colors hover:text-zinc-200"
                    >
                      <X className="h-3.5 w-3.5" />
                    </button>
                  )}
                </div>
              ) : channel === 'image' ? (
                <div className="space-y-3.5">
                  {!selectedFile ? (
                    <div
                      role="button"
                      tabIndex={0}
                      onClick={() => fileInputRef.current?.click()}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault()
                          fileInputRef.current?.click()
                        }
                      }}
                      onDragOver={(e) => {
                        e.preventDefault()
                        setIsDragging(true)
                      }}
                      onDragLeave={(e) => {
                        e.preventDefault()
                        setIsDragging(false)
                      }}
                      onDrop={(e) => {
                        e.preventDefault()
                        setIsDragging(false)
                        handleSelectImageFile(e.dataTransfer?.files?.[0])
                      }}
                      className={`flex cursor-pointer flex-col items-center justify-center rounded-xl border border-dashed px-4 py-8 text-center transition-colors ${
                        isDragging
                          ? 'border-cyan-400 bg-cyan-400/10'
                          : 'border-slate-700/80 bg-[#0B0E14]/65 hover:border-slate-500'
                      }`}
                    >
                      <Upload className="h-5 w-5 text-cyan-400" />
                      <p className="mt-2 text-xs font-medium text-zinc-100">
                        Drop, paste, or click to upload image / QR
                      </p>
                      <p className="mt-1 text-[11px] text-zinc-400">
                        PNG, JPEG, or WEBP (max 5 MB)
                      </p>
                    </div>
                  ) : (
                    <div className="space-y-2.5">
                      <div className="flex items-center justify-between gap-3 rounded-xl border border-slate-700/70 bg-[#0B0E14]/70 p-3">
                        <div className="flex min-w-0 items-center gap-3">
                          {previewUrl ? (
                            <img
                              src={previewUrl}
                              alt="Selected upload preview"
                              className="h-12 w-12 shrink-0 rounded-lg border border-slate-700/70 object-cover"
                            />
                          ) : (
                            <div className="flex h-12 w-12 shrink-0 items-center justify-center rounded-lg border border-slate-700/70 bg-[#12161F]">
                              <FileImage className="h-5 w-5 text-cyan-400" />
                            </div>
                          )}
                          <div className="min-w-0">
                            <p className="truncate text-xs font-medium text-zinc-100">
                              {selectedFile.name}
                            </p>
                            <p className="mt-0.5 font-mono text-[10px] tabular-nums text-zinc-400">
                              {formatFileSize(selectedFile.size)} · {selectedFile.type}
                            </p>
                          </div>
                        </div>
                        <button
                          type="button"
                          onClick={clearSelectedFile}
                          aria-label="Remove selected image"
                          className="shrink-0 rounded-md border border-slate-700/80 bg-[#12161F]/80 p-1.5 text-zinc-400 transition-colors hover:border-red-500/60 hover:text-red-300"
                        >
                          <X className="h-3.5 w-3.5" />
                        </button>
                      </div>

                      <div className="flex flex-wrap items-center gap-2">
                        <button
                          type="button"
                          onClick={() => setRedactMode((prev) => !prev)}
                          className={`rounded-lg border px-2.5 py-1 text-[11px] font-medium transition-colors ${
                            redactMode
                              ? 'border-cyan-400 bg-cyan-500/20 text-cyan-200'
                              : 'border-slate-700/80 bg-[#0B0E14]/70 text-zinc-300 hover:border-cyan-400/60 hover:text-cyan-200'
                          }`}
                        >
                          {redactMode ? 'Redact PII: On (drag blackout box)' : 'Redact PII'}
                        </button>
                        {redactionRects.length > 0 && (
                          <button
                            type="button"
                            onClick={() => {
                              setRedactionRects([])
                              setDraftRect(null)
                            }}
                            className="rounded-lg border border-slate-700/80 bg-[#0B0E14]/70 px-2.5 py-1 text-[11px] font-medium text-zinc-300 transition-colors hover:border-amber-400/60 hover:text-amber-200"
                          >
                            Reset Redactions ({redactionRects.length})
                          </button>
                        )}
                      </div>

                      {(redactMode || redactionRects.length > 0) && previewUrl && (
                        <div className="overflow-hidden rounded-xl border border-slate-700/80 bg-[#0B0E14]/90 p-2">
                          <canvas
                            ref={redactCanvasRef}
                            onPointerDown={handleRedactPointerDown}
                            onPointerMove={handleRedactPointerMove}
                            onPointerUp={handleRedactPointerUp}
                            onPointerCancel={handleRedactPointerUp}
                            className={`mx-auto block max-h-64 w-auto max-w-full touch-none rounded ${
                              redactMode ? 'cursor-crosshair' : 'cursor-default'
                            }`}
                          />
                          <p className="mt-1.5 text-center text-[10px] text-zinc-400">
                            {redactMode
                              ? 'Drag rectangles over phone numbers, balances, or account IDs before uploading.'
                              : 'Blackout redactions will be baked into the image before leaving your browser.'}
                          </p>
                        </div>
                      )}
                    </div>
                  )}

                  <input
                    ref={fileInputRef}
                    type="file"
                    accept="image/png,image/jpeg,image/webp"
                    className="hidden"
                    onChange={(e) => handleSelectImageFile(e.target.files?.[0])}
                  />

                  <div className="flex items-center gap-2 rounded-xl border border-slate-700/70 bg-[#0B0E14]/70 px-3 py-2 transition-colors focus-within:border-cyan-400">
                    <label htmlFor="scan-image-context" className="sr-only">
                      Optional context note
                    </label>
                    <input
                      id="scan-image-context"
                      type="text"
                      maxLength={500}
                      value={contextNote}
                      onChange={(e) => setContextNote(e.target.value)}
                      placeholder="Optional note (e.g., 'Scan to receive refund')..."
                      className="w-full bg-transparent text-xs text-zinc-100 placeholder-zinc-500 focus:outline-none"
                    />
                    {contextNote && (
                      <button
                        type="button"
                        onClick={() => setContextNote('')}
                        aria-label="Clear context note"
                        className="text-zinc-500 hover:text-zinc-200"
                      >
                        <X className="h-3.5 w-3.5" />
                      </button>
                    )}
                  </div>

                  <p className="rounded-lg border border-amber-500/25 bg-amber-500/10 px-3 py-2 text-[11px] leading-relaxed text-amber-200/90">
                    Screenshots are sent to Google Gemini Vision for analysis. Redaction is optional — use the Redact PII brush to black out OTPs, phone numbers, or account numbers before submitting, as unredacted regions are sent as uploaded.
                  </p>
                </div>
              ) : (
                <div className="relative rounded-xl border border-slate-700/70 bg-[#0B0E14]/70 px-3.5 py-2.5 transition-colors focus-within:border-cyan-400">
                  <label htmlFor="scan-text-input" className="sr-only">
                    {activeChannel.label} content to analyze
                  </label>
                  <textarea
                    id="scan-text-input"
                    rows={4}
                    value={content}
                    onChange={(e) => {
                      setContent(e.target.value)
                      if (!e.target.value.trim()) setPastedUrlHint('')
                    }}
                    placeholder={activeChannel.placeholder}
                    className="w-full resize-none bg-transparent pr-6 font-mono text-[13px] text-zinc-100 placeholder-zinc-500 focus:outline-none"
                  />
                  {content && (
                    <button
                      type="button"
                      onClick={() => {
                        setContent('')
                        setPastedUrlHint('')
                      }}
                      aria-label="Clear text input"
                      className="absolute right-2.5 top-2.5 rounded p-0.5 text-zinc-500 transition-colors hover:text-zinc-200"
                    >
                      <X className="h-3.5 w-3.5" />
                    </button>
                  )}
                </div>
              )}

              {/* Pasted URL Auto-Switch Prompt (SMS Tab) */}
              {channel === 'sms' && pastedUrlHint && (
                <button
                  type="button"
                  onClick={() => handleDeepScanUrl(pastedUrlHint)}
                  className="inline-flex items-center gap-1.5 rounded-full border border-cyan-500/40 bg-cyan-500/10 px-3 py-1 text-[11px] font-medium text-cyan-300 transition-colors hover:bg-cyan-500/20"
                >
                  <Link2 className="h-3 w-3" />
                  <span>URL detected — Switch to URL tab</span>
                </button>
              )}

              {/* Real-Time Client-Side Pre-Flight Chips */}
              {preflightChips.length > 0 && (
                <div className="flex flex-wrap gap-1.5">
                  {preflightChips.map((chip) => (
                    <span
                      key={chip.key}
                      className={`rounded-full border px-2.5 py-0.5 font-mono text-[10px] font-medium ${chip.tone}`}
                    >
                      {chip.label}
                    </span>
                  ))}
                </div>
              )}
              </div>

              <div className="space-y-3">
              {/* Primary CTA */}
              <button
                type="submit"
                disabled={submitting}
                className="inline-flex w-full items-center justify-center gap-2 rounded-xl bg-cyan-400 px-4 py-2.5 text-sm font-semibold text-zinc-950 transition-colors hover:bg-cyan-300 disabled:cursor-not-allowed disabled:opacity-65"
              >
                {submitting && <Loader2 className="h-4 w-4 animate-spin" />}
                <span>
                  {submitting
                    ? channel === 'image'
                      ? 'Scanning Image / QR...'
                      : 'Analyzing...'
                    : 'Analyze & Submit'}
                </span>
              </button>

              {/* Inline 3-Step Pipeline Progress */}
              {submitting && (
                <div className="space-y-2 rounded-xl border border-slate-800/80 bg-[#0B0E14]/65 p-3">
                  <div className="h-1 w-full overflow-hidden rounded-full bg-slate-800">
                    <div
                      className="h-full rounded-full bg-cyan-400 transition-all duration-500"
                      style={{ width: `${((pipelineStep + 1) / PIPELINE_STEPS.length) * 100}%` }}
                    />
                  </div>
                  <ol className="space-y-1 text-[11px]">
                    {PIPELINE_STEPS.map((label, idx) => {
                      const done = idx < pipelineStep
                      const active = idx === pipelineStep
                      return (
                        <li
                          key={label}
                          className={`flex items-center gap-2 font-mono ${
                            done
                              ? 'text-emerald-300'
                              : active
                                ? 'text-cyan-300'
                                : 'text-zinc-500'
                          }`}
                        >
                          {done ? (
                            <Check className="h-3 w-3 shrink-0" />
                          ) : active ? (
                            <Loader2 className="h-3 w-3 shrink-0 animate-spin" />
                          ) : (
                            <span className="h-1.5 w-1.5 rounded-full bg-slate-700" />
                          )}
                          <span>
                            {idx + 1}. {label}
                          </span>
                        </li>
                      )
                    })}
                  </ol>
                </div>
              )}

              <div className="pt-0.5 text-[11px] text-slate-500">
                <span className="font-mono">Ctrl + Enter to scan</span>
              </div>
              </div>
            </form>
          </div>

          {/* Recent Scans Quick-Tray Card */}
          <div className="overflow-hidden rounded-2xl border border-slate-700/50 bg-[#12161F]/45 shadow-[0_8px_32px_rgba(0,0,0,0.45)] backdrop-blur-sm">
            <div className="flex items-center justify-between border-b border-slate-800/80 px-5 py-3">
              <div className="flex items-center gap-2">
                <Clock className="h-3.5 w-3.5 text-cyan-400" />
                <h2 className="text-xs font-semibold uppercase tracking-wider text-zinc-300">
                  Recent Scans
                </h2>
              </div>
              <span className="font-mono text-[11px] tabular-nums text-zinc-500">
                Latest {recentScans.length}
              </span>
            </div>

            <div className="p-3">
              {loadingRecent ? (
                <div className="flex items-center justify-center py-6 text-xs text-zinc-400">
                  <Loader2 className="mr-2 h-3.5 w-3.5 animate-spin text-cyan-400" />
                  Loading recent scans...
                </div>
              ) : recentScans.length === 0 ? (
                <p className="px-2 py-5 text-center text-xs text-zinc-500">
                  No scans yet. Your latest 4 reports will appear here.
                </p>
              ) : (
                <div className="space-y-2">
                  {recentScans.map((item) => {
                    const Icon = getChannelIcon(item.channel)
                    const score = Math.round(Number(item.risk_score ?? 0))
                    const isSelected = latestReport?.id === item.id
                    const isLoadingThis = loadingReportId === item.id

                    return (
                      <button
                        key={item.id}
                        type="button"
                        onClick={() => handleSelectRecent(item.id)}
                        className={`flex w-full items-center gap-3 rounded-xl border px-3 py-2.5 text-left transition-colors ${
                          isSelected
                            ? 'border-cyan-400/60 bg-cyan-400/5'
                            : 'border-slate-800/80 bg-[#0B0E14]/55 hover:border-slate-600/80'
                        }`}
                      >
                        <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border border-slate-700/70 bg-[#12161F]/80 text-cyan-400">
                          {isLoadingThis ? (
                            <Loader2 className="h-3.5 w-3.5 animate-spin" />
                          ) : (
                            <Icon className="h-3.5 w-3.5" />
                          )}
                        </div>
                        <div className="min-w-0 flex-1">
                          <p className="truncate font-mono text-xs text-slate-200">
                            {item.content}
                          </p>
                          <p className="mt-0.5 font-mono text-[10px] tabular-nums text-zinc-500">
                            #{item.id} · {formatRelativeTime(item.created_at, nowMs)}
                          </p>
                        </div>
                        <span
                          className={`shrink-0 rounded-md border px-2 py-0.5 font-mono text-[11px] font-semibold tabular-nums ${scoreBadgeClass(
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
          </div>
        </div>

        {/* Right Column: Live Threat Analysis Report */}
        <section className="flex flex-col lg:col-span-7" aria-label="Live Threat Analysis Report">
          {latestReport ? (
            <RiskCard report={latestReport} onDeepScanUrl={handleDeepScanUrl} />
          ) : (
            <div className="flex h-full min-h-[420px] flex-1 flex-col items-center justify-center rounded-2xl border border-slate-700/50 bg-[#12161F]/45 px-6 py-12 text-center shadow-[0_8px_32px_rgba(0,0,0,0.45)] backdrop-blur-sm">
              <div className="flex h-12 w-12 items-center justify-center rounded-xl border border-cyan-500/25 bg-cyan-500/10 text-cyan-400/80">
                <Shield className="h-6 w-6" />
              </div>
              <p className="mt-4 max-w-sm text-sm font-medium text-zinc-200">
                Submit a threat or pick a recent scan to inspect
              </p>
            </div>
          )}
        </section>
      </div>
    </div>
  )
}
