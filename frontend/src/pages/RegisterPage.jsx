import { useState } from 'react'
import { AlertCircle, Eye, EyeOff, Loader2 } from 'lucide-react'
import { Link, Navigate, useNavigate } from 'react-router-dom'
import { extractApiError } from '../api/client'
import InteractiveDotGrid from '../components/InteractiveDotGrid'
import ZeroRiskLogo from '../components/ZeroRiskLogo'
import { useAuth } from '../context/AuthContext'

const ROLES = ['User', 'Analyst', 'Admin']

export default function RegisterPage() {
  const { isAuthenticated, register } = useAuth()
  const navigate = useNavigate()

  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [role, setRole] = useState('User')
  const [showPassword, setShowPassword] = useState(false)
  const [error, setError] = useState('')
  const [submitting, setSubmitting] = useState(false)

  if (isAuthenticated) {
    return <Navigate to="/scan" replace />
  }

  const handleSubmit = async (e) => {
    e.preventDefault()
    setError('')

    const trimmedEmail = email.trim()
    if (!trimmedEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmedEmail)) {
      setError('Please enter a valid email address.')
      return
    }
    if (password.length < 8) {
      setError('Password must be at least 8 characters long.')
      return
    }
    if (password.length > 72) {
      setError('Password cannot exceed 72 characters.')
      return
    }
    if (password !== confirmPassword) {
      setError('Passwords do not match.')
      return
    }

    setSubmitting(true)
    try {
      await register({ email: trimmedEmail, password, role })
      navigate('/scan', { replace: true })
    } catch (err) {
      setError(extractApiError(err, 'Could not create account. Please try again.'))
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="relative flex min-h-[calc(100vh-56px)] items-center justify-center px-4 py-12">
      <InteractiveDotGrid />

      <div className="relative z-10 w-full max-w-md rounded-2xl border border-slate-700/50 bg-[#12161F]/35 p-8 shadow-[0_8px_32px_rgba(0,0,0,0.45)] backdrop-blur-sm">
        <div className="mb-6 flex flex-col items-center text-center">
          <ZeroRiskLogo size={40} showWordmark={false} />
          <h1 className="mt-4 text-xl font-semibold tracking-tight text-white">
            Create your ZeroRisk account
          </h1>
        </div>

        {error && (
          <div
            role="alert"
            className="mb-4 flex items-start gap-2 rounded-lg border border-red-500/35 bg-red-500/10 px-3 py-2.5 text-xs text-red-300"
          >
            <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-red-400" />
            <span>{error}</span>
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4" noValidate>
          <div>
            <label
              htmlFor="register-email"
              className="mb-1.5 block text-xs font-medium text-zinc-300"
            >
              Email Address
            </label>
            <input
              id="register-email"
              type="email"
              autoComplete="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="you@example.com"
              className="w-full rounded-lg border border-slate-700/70 bg-[#0B0E14]/65 px-3.5 py-2.5 text-sm text-zinc-100 placeholder-zinc-500 transition-colors focus:border-cyan-400 focus:outline-none"
            />
          </div>

          <div>
            <label
              htmlFor="register-password"
              className="mb-1.5 block text-xs font-medium text-zinc-300"
            >
              Password <span className="text-zinc-500">(min 8 chars)</span>
            </label>
            <div className="relative">
              <input
                id="register-password"
                type={showPassword ? 'text' : 'password'}
                autoComplete="new-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="At least 8 characters"
                className="w-full rounded-lg border border-slate-700/70 bg-[#0B0E14]/65 py-2.5 pl-3.5 pr-10 text-sm text-zinc-100 placeholder-zinc-500 transition-colors focus:border-cyan-400 focus:outline-none"
              />
              <button
                type="button"
                onClick={() => setShowPassword((prev) => !prev)}
                aria-label={showPassword ? 'Hide password' : 'Show password'}
                className="absolute right-3 top-1/2 -translate-y-1/2 text-zinc-500 transition-colors hover:text-zinc-300"
              >
                {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
              </button>
            </div>
          </div>

          <div>
            <label
              htmlFor="register-confirm"
              className="mb-1.5 block text-xs font-medium text-zinc-300"
            >
              Confirm Password
            </label>
            <input
              id="register-confirm"
              type={showPassword ? 'text' : 'password'}
              autoComplete="new-password"
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              placeholder="Repeat password"
              className="w-full rounded-lg border border-slate-700/70 bg-[#0B0E14]/65 px-3.5 py-2.5 text-sm text-zinc-100 placeholder-zinc-500 transition-colors focus:border-cyan-400 focus:outline-none"
            />
          </div>

          <div>
            <label
              htmlFor="register-role"
              className="mb-1.5 block text-xs font-medium text-zinc-300"
            >
              Account Role
            </label>
            <select
              id="register-role"
              value={role}
              onChange={(e) => setRole(e.target.value)}
              className="w-full rounded-lg border border-slate-700/70 bg-[#0B0E14]/65 px-3.5 py-2.5 text-sm text-zinc-100 transition-colors focus:border-cyan-400 focus:outline-none"
            >
              {ROLES.map((item) => (
                <option key={item} value={item} className="bg-[#12161F] text-zinc-100">
                  {item}
                </option>
              ))}
            </select>
          </div>

          <button
            type="submit"
            disabled={submitting}
            className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-cyan-400 px-4 py-2.5 text-sm font-semibold text-zinc-950 transition-colors hover:bg-cyan-300 disabled:cursor-not-allowed disabled:opacity-60"
          >
            {submitting && <Loader2 className="h-4 w-4 animate-spin" />}
            <span>{submitting ? 'Creating account...' : 'Create Account'}</span>
          </button>
        </form>

        <div className="mt-6 border-t border-slate-800/80 pt-5 text-center text-xs text-zinc-400">
          Already have an account?{' '}
          <Link to="/login" className="font-medium text-cyan-400 transition-colors hover:text-cyan-300">
            Sign in
          </Link>
        </div>
      </div>
    </div>
  )
}
