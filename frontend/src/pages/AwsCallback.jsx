import { useEffect, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { useAuth } from '@/hooks/useAuth'
import api from '@/services/api'

/**
 * AWS SSO callback page — route: /auth/aws
 *
 * vvconnect delivers the presigned STS token as a URL fragment:
 *   https://manager.example.com/auth/aws#ssm-aws-v1.<base64url>
 *
 * This page:
 *   1. Reads the token from location.hash
 *   2. POSTs it to POST /api/v1/auth/aws
 *   3. Stores the returned JWT via loginWithToken()
 *   4. Redirects to /
 *
 * The token is never written to any log or state that persists.
 */
export default function AwsCallback() {
  const { loginWithToken } = useAuth()
  const navigate = useNavigate()
  const [error, setError] = useState(null)
  const ran = useRef(false)

  useEffect(() => {
    // Strict mode runs effects twice in dev; guard against double-POST
    if (ran.current) return
    ran.current = true

    const hash = window.location.hash
    // Hash starts with '#'; the token follows immediately
    const token = hash.startsWith('#') ? hash.slice(1) : hash

    if (!token) {
      setError('No token found in URL. Open this page via vvconnect.')
      return
    }

    async function exchange() {
      try {
        const res = await api.post('/auth/aws', { token })
        await loginWithToken(res.data.access_token)
        navigate('/', { replace: true })
      } catch (err) {
        const detail =
          err?.response?.data?.detail ||
          err?.response?.data?.message ||
          err?.message ||
          'AWS sign-in failed.'
        setError(detail)
      }
    }

    exchange()
    // loginWithToken and navigate are stable refs — safe to omit from deps
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  if (error) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-background">
        <div className="w-full max-w-sm rounded-lg border border-border bg-card p-8 space-y-4 text-center">
          <h1 className="text-xl font-semibold text-foreground">Sign-in failed</h1>
          <p className="text-sm text-destructive" role="alert">{error}</p>
          <a
            href="/login"
            className="inline-block text-sm text-primary underline underline-offset-2"
          >
            Back to login
          </a>
        </div>
      </div>
    )
  }

  return (
    <div className="flex min-h-screen items-center justify-center bg-background">
      <div className="w-full max-w-sm rounded-lg border border-border bg-card p-8 text-center space-y-3">
        <div className="mx-auto h-8 w-8 animate-spin rounded-full border-4 border-muted border-t-primary" />
        <p className="text-sm text-muted-foreground">Signing in with AWS…</p>
      </div>
    </div>
  )
}
