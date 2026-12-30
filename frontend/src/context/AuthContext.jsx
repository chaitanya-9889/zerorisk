import { createContext, useCallback, useContext, useEffect, useState } from 'react'
import apiClient, {
  clearStoredToken,
  getStoredToken,
  setStoredToken,
  UNAUTHORIZED_EVENT,
} from '../api/client'

const AuthContext = createContext(null)

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null)
  const [loading, setLoading] = useState(() => Boolean(getStoredToken()))

  const logout = useCallback(() => {
    clearStoredToken()
    setUser(null)
  }, [])

  useEffect(() => {
    const handleUnauthorized = () => {
      setUser(null)
      setLoading(false)
    }
    window.addEventListener(UNAUTHORIZED_EVENT, handleUnauthorized)
    return () => window.removeEventListener(UNAUTHORIZED_EVENT, handleUnauthorized)
  }, [])

  useEffect(() => {
    const token = getStoredToken()
    if (!token) {
      return
    }

    let cancelled = false
    let retryTimer
    // A sleeping backend can fail the first request. Retry, and keep the token
    // unless the server actually rejects it.
    const loadUser = (attempt) => {
      apiClient
        .get('/auth/me')
        .then((res) => {
          if (cancelled) return
          setUser(res.data)
          setLoading(false)
        })
        .catch((error) => {
          if (cancelled) return
          const status = error?.response?.status
          if ((!status || status >= 500) && attempt < 3) {
            retryTimer = setTimeout(() => loadUser(attempt + 1), 3000 * (attempt + 1))
            return
          }
          if (status === 401) clearStoredToken()
          setLoading(false)
        })
    }
    loadUser(0)

    return () => {
      cancelled = true
      clearTimeout(retryTimer)
    }
  }, [])

  const login = useCallback(async ({ email, password }) => {
    const res = await apiClient.post('/auth/login', { email, password })
    const { access_token: accessToken, user: loggedInUser } = res.data
    setStoredToken(accessToken)
    setUser(loggedInUser)
    return loggedInUser
  }, [])

  const register = useCallback(
    async ({ email, password }) => {
      await apiClient.post('/auth/register', { email, password })
      return login({ email, password })
    },
    [login],
  )

  return (
    <AuthContext.Provider
      value={{
        user,
        loading,
        isAuthenticated: Boolean(user),
        login,
        register,
        logout,
      }}
    >
      {children}
    </AuthContext.Provider>
  )
}

// eslint-disable-next-line react-refresh/only-export-components
export function useAuth() {
  const ctx = useContext(AuthContext)
  if (!ctx) {
    throw new Error('useAuth must be used inside an AuthProvider')
  }
  return ctx
}
