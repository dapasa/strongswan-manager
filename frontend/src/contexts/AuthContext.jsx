import { createContext, useContext, useEffect, useState, useCallback, useMemo } from 'react'
import api, { setTokenGetter } from '@/services/api'

const AuthContext = createContext(null)

const TOKEN_KEY = 'vpnmanager_token'

/**
 * Local authentication provider.
 *
 * Stores the JWT in localStorage and validates it on mount by calling
 * GET /auth/me. Provides login(username, password), loginWithToken(accessToken),
 * and logout(). Exposes authMode fetched from GET /auth/mode on mount.
 */
function LocalAuthProvider({ children }) {
  const [user, setUser] = useState(null)
  const [isLoading, setIsLoading] = useState(true)
  const [profileError, setProfileError] = useState(null)
  const [authMode, setAuthMode] = useState(null)

  // Wire the stored token into every Axios request
  useEffect(() => {
    setTokenGetter(() => localStorage.getItem(TOKEN_KEY))
  }, [])

  // Fetch auth mode once on mount (public endpoint — no token needed)
  useEffect(() => {
    api
      .get('/auth/mode')
      .then((res) => setAuthMode(res.data.auth_mode ?? 'local'))
      .catch(() => setAuthMode('local'))
  }, [])

  // Listen for 401 events from the Axios interceptor — clear session
  useEffect(() => {
    function handleExpired() {
      localStorage.removeItem(TOKEN_KEY)
      setUser(null)
      setProfileError(new Error('Session expired. Please log in again.'))
    }
    window.addEventListener('auth:expired', handleExpired)
    return () => window.removeEventListener('auth:expired', handleExpired)
  }, [])

  // On mount: validate any stored token by fetching /auth/me
  useEffect(() => {
    const storedToken = localStorage.getItem(TOKEN_KEY)
    if (!storedToken) {
      setIsLoading(false)
      return
    }

    let cancelled = false
    setIsLoading(true)

    api
      .get('/auth/me')
      .then((res) => {
        if (!cancelled) {
          setUser(res.data)
          setProfileError(null)
        }
      })
      .catch(() => {
        if (!cancelled) {
          localStorage.removeItem(TOKEN_KEY)
          setUser(null)
        }
      })
      .finally(() => {
        if (!cancelled) setIsLoading(false)
      })

    return () => {
      cancelled = true
    }
  }, [])

  const login = useCallback(async (username, password) => {
    setProfileError(null)
    const res = await api.post('/auth/token', { username, password })
    const token = res.data.access_token
    localStorage.setItem(TOKEN_KEY, token)
    setTokenGetter(() => localStorage.getItem(TOKEN_KEY))

    // Fetch profile after storing the token
    const profileRes = await api.get('/auth/me')
    setUser(profileRes.data)
  }, [])

  /**
   * Store an already-obtained access token and fetch the user profile.
   * Used by the AwsCallback page after a successful POST /auth/aws.
   */
  const loginWithToken = useCallback(async (accessToken) => {
    setProfileError(null)
    localStorage.setItem(TOKEN_KEY, accessToken)
    setTokenGetter(() => localStorage.getItem(TOKEN_KEY))
    const profileRes = await api.get('/auth/me')
    setUser(profileRes.data)
  }, [])

  const logout = useCallback(() => {
    localStorage.removeItem(TOKEN_KEY)
    setUser(null)
    setProfileError(null)
  }, [])

  /**
   * Revoke all sessions on the server, then perform a local logout.
   * The current token is used for the backend call, then discarded.
   */
  const logoutAll = useCallback(async () => {
    try {
      await api.post('/auth/logout-all')
    } catch {
      // Ignore errors — the server call is best-effort; local logout still happens.
    }
    logout()
  }, [logout])

  const value = useMemo(
    () => ({
      /** User profile from GET /auth/me */
      user,
      /** Convenience: user's role string (admin | operator | viewer) */
      role: user?.role ?? null,
      /** Whether the user has a validated profile */
      isAuthenticated: user !== null,
      /** True while initial token validation is in-flight */
      isLoading,
      /** Error from last login or profile fetch */
      profileError,
      /** Auth mode from GET /auth/mode: 'local' | 'oidc' | 'aws'. null while loading. */
      authMode,
      /** login(username, password) — returns a Promise */
      login,
      /** Store an access token and fetch the profile (used by AwsCallback) */
      loginWithToken,
      /** Clear session locally */
      logout,
      /** Revoke all sessions on the server, then clear session locally */
      logoutAll,
    }),
    [user, isLoading, profileError, authMode, login, loginWithToken, logout, logoutAll],
  )

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}

/**
 * Main auth context provider.
 */
export function AuthContextProvider({ children }) {
  return <LocalAuthProvider>{children}</LocalAuthProvider>
}

/**
 * Hook to access auth state from any component.
 *
 * @returns {{ user, role, isAuthenticated, isLoading, profileError, login, logout }}
 */
export function useAuthContext() {
  const ctx = useContext(AuthContext)
  if (ctx === null) {
    throw new Error('useAuthContext must be used within an AuthContextProvider')
  }
  return ctx
}
