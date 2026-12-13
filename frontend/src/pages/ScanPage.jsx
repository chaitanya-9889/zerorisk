import { useEffect, useRef, useState } from 'react'
import {
  AlertCircle,
  FileImage,
  Link2,
  Loader2,
  Mail,
  MessageSquare,
  QrCode,
  ScanSearch,
  Sparkles,
  Upload,
  X,
} from 'lucide-react'
import apiClient, { extractApiError } from '../api/client'
import RiskCard from '../components/RiskCard'

const ALLOWED_IMAGE_TYPES = ['image/png', 'image/jpeg', 'image/webp']
const MAX_IMAGE_BYTES = 5 * 1024 * 1024

const CHANNELS = [
  {
    id: 'url',
    label: 'URL',
    icon: Link2,
    placeholder: 'https://example.com/login or suspicious link...',
    helper: 'Checks lexical/structural URL signals, redirect hops, Punycode/lookalikes, plus WHOIS.',
  },
  {
    id: 'sms',
    label: 'SMS',
    icon: MessageSquare,
    placeholder: 'Paste the suspicious SMS message body (e.g., bank KYC, UPI alert)...',
    helper: 'Evaluates TF-IDF text weights including Indian UPI/KYC/banking scam patterns.',
  },
  {
    id: 'email',
    label: 'Email',
    icon: Mail,
    placeholder: 'Paste the suspicious email subject and body...',
    helper: 'Highlights phishing phrases and credential-harvesting language.',
  },
  {
    id: 'image',
    label: 'Image / QR',
    icon: QrCode,
    placeholder: '',
    helper: 'Upload a screenshot or QR code (PNG, JPEG, WEBP, max 5 MB) for multimodal & URL analysis.',
  },
]

const SAMPLE_PAYLOADS = [
  {
    label: 'Safe URL',
    channel: 'url',
    tone: 'emerald',
    content: 'https://www.google.com',
  },
  {
    label: 'Phishing HTTPS URL',
    channel: 'url',
    tone: 'rose',
    content: 'https://secure-sbi-kyc-update-login.xyz/verify',
  },
  {
    label: 'Lookalike / Punycode URL',
    channel: 'url',
    tone: 'rose',
    content: 'https://xn--pple-43d.com/verify-account',
  },
  {
    label: 'Indian UPI/KYC Scam SMS',
    channel: 'sms',
    tone: 'amber',
    content:
      'URGENT: Your SBI Bank KYC will expire today. Update PAN & UPI PIN now at http://sbi-kyc-verify.tk or your account will be blocked.',
  },
  {
    label: 'Phishing Email',
    channel: 'email',
    tone: 'rose',
    content:
      'Subject: Urgent Account Verification Required\n\nDear Customer, unusual activity was detected on your corporate banking profile. Verify your login credentials immediately at https://secure-bank-verify-login.xyz/update to prevent suspension.',
  },
]

function formatFileSize(bytes) {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B'
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`
}

const SAMPLE_TONE_CLASSES = {
  emerald: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300 hover:bg-emerald-500/20',
  amber: 'border-amber-500/30 bg-amber-500/10 text-amber-300 hover:bg-amber-500/20',
  rose: 'border-rose-500/30 bg-rose-500/10 text-rose-300 hover:bg-rose-500/20',
}

export default function ScanPage() {
  const [channel, setChannel] = useState('url')
  const [content, setContent] = useState('')
  const [selectedFile, setSelectedFile] = useState(null)
  const [previewUrl, setPreviewUrl] = useState('')
  const [contextNote, setContextNote] = useState('')
  const [isDragging, setIsDragging] = useState(false)
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState('')
  const [latestReport, setLatestReport] = useState(null)
  const fileInputRef = useRef(null)

  const activeChannel = CHANNELS.find((item) => item.id === channel) || CHANNELS[0]

  useEffect(() => {
    return () => {
      if (previewUrl) {
        URL.revokeObjectURL(previewUrl)
      }
    }
  }, [previewUrl])

  const clearSelectedFile = () => {
    if (previewUrl) {
      URL.revokeObjectURL(previewUrl)
    }
    setSelectedFile(null)
    setPreviewUrl('')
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
  }

  const handleChannelChange = (nextChannel) => {
    setChannel(nextChannel)
    setError('')
  }

  const handleApplySample = (sample) => {
    setChannel(sample.channel)
    setContent(sample.content)
    setError('')
  }

  const handleSubmit = async (e) => {
    e.preventDefault()
    setError('')

    if (channel === 'image') {
      if (!selectedFile) {
        setError('Please upload a PNG, JPEG, or WEBP screenshot or QR code to analyze.')
        return
      }
      setSubmitting(true)
      try {
        const formData = new FormData()
        formData.append('file', selectedFile)
        if (contextNote.trim()) {
          formData.append('context_note', contextNote.trim())
        }
        const response = await apiClient.post('/reports/submit-image', formData, {
          timeout: 25000,
        })
        setLatestReport(response.data)
      } catch (err) {
        setError(extractApiError(err, 'Failed to analyze image/QR upload. Please try again.'))
      } finally {
        setSubmitting(false)
      }
      return
    }

    const cleaned = content.trim()
    if (!cleaned) {
      setError(`Please enter a ${activeChannel.label} to analyze.`)
      return
    }

    setSubmitting(true)
    try {
      const response = await apiClient.post('/reports/submit', {
        channel,
        content: cleaned,
      })
      setLatestReport(response.data)
    } catch (err) {
      setError(extractApiError(err, 'Failed to analyze submission. Please try again.'))
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="mx-auto max-w-5xl px-4 py-8 sm:px-6">
      <div className="mb-6">
        <div className="inline-flex items-center gap-2 rounded-full border border-cyan-500/30 bg-cyan-500/10 px-3 py-1 text-xs font-semibold text-cyan-300">
          <ScanSearch className="h-3.5 w-3.5" />
          <span>Multi-Channel Explainable Threat Scanner</span>
        </div>
        <h1 className="mt-3 text-2xl font-bold tracking-tight text-white sm:text-3xl">
          Inspect Suspicious URLs, SMS, or Emails
        </h1>
        <p className="mt-1.5 text-sm text-slate-400">
          Submit an indicator to generate a 0–100 risk score, human-readable red flags, and cached
          WHOIS domain enrichment.
        </p>
      </div>

      <div className="rounded-2xl border border-slate-800 bg-slate-900/80 p-5 shadow-xl shadow-black/30 sm:p-6">
        {/* Channel Tab Switcher */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 pb-4">
          <div className="inline-flex rounded-xl border border-slate-800 bg-slate-950 p-1">
            {CHANNELS.map((item) => {
              const Icon = item.icon
              const isSelected = channel === item.id
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => handleChannelChange(item.id)}
                  className={`inline-flex items-center gap-2 rounded-lg px-4 py-2 text-sm font-semibold transition ${
                    isSelected
                      ? 'bg-cyan-500 text-slate-950 shadow-sm'
                      : 'text-slate-400 hover:text-white'
                  }`}
                >
                  <Icon className="h-4 w-4" />
                  <span>{item.label}</span>
                </button>
              )
            })}
          </div>
          <p className="text-xs text-slate-400">{activeChannel.helper}</p>
        </div>

        {/* 1-Click Sample Buttons */}
        <div className="mt-4 flex flex-wrap items-center gap-2">
          <span className="inline-flex items-center gap-1 text-xs font-medium text-slate-400">
            <Sparkles className="h-3.5 w-3.5 text-cyan-400" />
            Try Sample:
          </span>
          {SAMPLE_PAYLOADS.map((sample) => (
            <button
              key={sample.label}
              type="button"
              onClick={() => handleApplySample(sample)}
              className={`rounded-lg border px-2.5 py-1 text-xs font-medium transition ${
                SAMPLE_TONE_CLASSES[sample.tone]
              }`}
            >
              {sample.label}
            </button>
          ))}
        </div>

        {error && (
          <div
            role="alert"
            className="mt-4 flex items-start gap-2.5 rounded-xl border border-rose-500/40 bg-rose-500/10 p-3.5 text-xs text-rose-200"
          >
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
            <span>{error}</span>
          </div>
        )}

        <form onSubmit={handleSubmit} className="mt-4 space-y-4">
          {channel === 'url' ? (
            <div>
              <label htmlFor="scan-url-input" className="sr-only">
                URL to analyze
              </label>
              <input
                id="scan-url-input"
                type="text"
                value={content}
                onChange={(e) => setContent(e.target.value)}
                placeholder={activeChannel.placeholder}
                className="w-full rounded-xl border border-slate-700 bg-slate-950 px-4 py-3 font-mono text-sm text-white placeholder-slate-500 transition focus:border-cyan-500 focus:outline-none focus:ring-2 focus:ring-cyan-500/20"
              />
            </div>
          ) : channel === 'image' ? (
            <div className="space-y-4">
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
                    const dropped = e.dataTransfer?.files?.[0]
                    handleSelectImageFile(dropped)
                  }}
                  className={`flex cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed p-8 text-center transition ${
                    isDragging
                      ? 'border-cyan-400 bg-cyan-500/10'
                      : 'border-slate-700 bg-slate-950/70 hover:border-cyan-500/60 hover:bg-slate-950'
                  }`}
                >
                  <div className="flex h-12 w-12 items-center justify-center rounded-xl border border-slate-800 bg-slate-900 text-cyan-400">
                    <Upload className="h-5 w-5" />
                  </div>
                  <p className="mt-3 text-sm font-semibold text-slate-200">
                    Drop a screenshot or QR code here, or click to browse
                  </p>
                  <p className="mt-1 text-xs text-slate-400">
                    Supports PNG, JPEG, or WEBP up to 5 MB (never stored as raw image bytes)
                  </p>
                </div>
              ) : (
                <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-slate-700 bg-slate-950/80 p-4">
                  <div className="flex items-center gap-4">
                    {previewUrl ? (
                      <img
                        src={previewUrl}
                        alt="Selected upload preview"
                        className="h-20 w-20 rounded-lg border border-slate-700 object-cover"
                      />
                    ) : (
                      <div className="flex h-20 w-20 items-center justify-center rounded-lg border border-slate-800 bg-slate-900">
                        <FileImage className="h-6 w-6 text-cyan-400" />
                      </div>
                    )}
                    <div className="min-w-0">
                      <p className="max-w-xs truncate text-sm font-semibold text-white">
                        {selectedFile.name}
                      </p>
                      <div className="mt-1.5 flex flex-wrap items-center gap-2">
                        <span className="rounded-md border border-cyan-500/30 bg-cyan-500/10 px-2 py-0.5 text-[11px] font-semibold text-cyan-300">
                          {formatFileSize(selectedFile.size)}
                        </span>
                        <span className="rounded-md border border-slate-700 bg-slate-800 px-2 py-0.5 text-[11px] text-slate-300">
                          {selectedFile.type}
                        </span>
                      </div>
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={clearSelectedFile}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-semibold text-slate-300 transition hover:border-rose-500/50 hover:bg-rose-500/10 hover:text-rose-200"
                  >
                    <X className="h-3.5 w-3.5" />
                    <span>Remove</span>
                  </button>
                </div>
              )}

              <input
                ref={fileInputRef}
                type="file"
                accept="image/png,image/jpeg,image/webp"
                className="hidden"
                onChange={(e) => handleSelectImageFile(e.target.files?.[0])}
              />

              <div>
                <label htmlFor="scan-image-context" className="block text-xs font-medium text-slate-400">
                  Optional Context Note
                </label>
                <input
                  id="scan-image-context"
                  type="text"
                  maxLength={500}
                  value={contextNote}
                  onChange={(e) => setContextNote(e.target.value)}
                  placeholder="e.g., Received via WhatsApp claiming bank KYC block or refund QR..."
                  className="mt-1.5 w-full rounded-xl border border-slate-700 bg-slate-950 px-4 py-2.5 text-sm text-white placeholder-slate-500 transition focus:border-cyan-500 focus:outline-none focus:ring-2 focus:ring-cyan-500/20"
                />
              </div>
            </div>
          ) : (
            <div>
              <label htmlFor="scan-text-input" className="sr-only">
                {activeChannel.label} content to analyze
              </label>
              <textarea
                id="scan-text-input"
                rows={4}
                value={content}
                onChange={(e) => setContent(e.target.value)}
                placeholder={activeChannel.placeholder}
                className="w-full rounded-xl border border-slate-700 bg-slate-950 px-4 py-3 text-sm text-white placeholder-slate-500 transition focus:border-cyan-500 focus:outline-none focus:ring-2 focus:ring-cyan-500/20"
              />
            </div>
          )}

          <div className="flex flex-wrap items-center justify-between gap-3">
            <span className="text-xs text-slate-500">
              Submitted reports are saved as <code className="text-slate-300">Auto-scored</code> in
              your history.
            </span>
            <button
              type="submit"
              disabled={submitting}
              className="inline-flex items-center gap-2 rounded-xl bg-cyan-500 px-5 py-2.5 text-sm font-semibold text-slate-950 shadow-lg shadow-cyan-500/20 transition hover:bg-cyan-400 disabled:cursor-not-allowed disabled:opacity-60"
            >
              {submitting ? (
                <>
                  <Loader2 className="h-4 w-4 animate-spin" />
                  <span>
                    {channel === 'image' ? 'Scanning Image / QR...' : 'Analyzing ML & WHOIS...'}
                  </span>
                </>
              ) : (
                <>
                  <ScanSearch className="h-4 w-4" />
                  <span>Analyze &amp; Submit</span>
                </>
              )}
            </button>
          </div>
        </form>
      </div>

      {latestReport && (
        <section className="mt-8" aria-label="Explainable Risk Card">
          <RiskCard report={latestReport} />
        </section>
      )}
    </div>
  )
}
