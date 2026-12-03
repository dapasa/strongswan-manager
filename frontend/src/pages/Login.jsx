import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { useAuth } from '@/hooks/useAuth'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'

/**
 * Login page.
 *
 * In local mode: username/password form.
 * In aws mode: instructions to open vvconnect to sign in via AWS SSO.
 *   The actual token exchange happens in /auth/aws (AwsCallback.jsx).
 *
 * Redirects to / after a successful login.
 */
export default function Login() {
  const { isAuthenticated, isLoading, login, authMode } = useAuth()
  const navigate = useNavigate()

  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState(null)
  const [submitting, setSubmitting] = useState(false)

  // If already authenticated, go to dashboard
  if (!isLoading && isAuthenticated) {
    navigate('/', { replace: true })
    return null
  }

  // Show nothing while checking stored token (brief flicker suppression)
  if (isLoading) {
    return null
  }

  // AWS mode — no password form; user must sign in via vvconnect
  if (authMode === 'aws') {
    return (
      <div className="flex min-h-screen items-center justify-center bg-background">
        <div className="w-full max-w-sm rounded-lg border border-border bg-card p-8 space-y-4">
          <div className="text-center">
            <h1 className="text-2xl font-bold text-foreground">VPN Manager</h1>
            <p className="mt-1 text-sm text-muted-foreground">
              Sign in with your AWS SSO account.
            </p>
          </div>

          <div className="rounded-md bg-muted p-4 text-sm space-y-2">
            <p className="font-medium text-foreground">How to sign in:</p>
            <ol className="list-decimal list-inside space-y-1 text-muted-foreground">
              <li>Open <strong>vvconnect</strong> on your device.</li>
              <li>Select <strong>VPN Manager</strong> from the app list.</li>
              <li>vvconnect will open this page and sign you in automatically.</li>
            </ol>
          </div>

          <p className="text-xs text-muted-foreground text-center">
            Your sign-in is verified against your AWS IAM Identity Center account.
            Permissions are derived automatically from your AWS role.
          </p>
        </div>
      </div>
    )
  }

  async function handleSubmit(e) {
    e.preventDefault()
    setError(null)
    setSubmitting(true)

    try {
      await login(username, password)
      navigate('/', { replace: true })
    } catch (err) {
      const msg =
        err?.response?.data?.detail ||
        err?.response?.data?.message ||
        err?.message ||
        'Login failed. Check your credentials.'
      setError(msg)
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="flex min-h-screen items-center justify-center bg-background">
      <div className="w-full max-w-sm rounded-lg border border-border bg-card p-8">
        <h1 className="mb-1 text-2xl font-bold text-foreground text-center">VPN Manager</h1>
        <p className="mb-6 text-sm text-muted-foreground text-center">
          Sign in to manage your StrongSwan VPN infrastructure.
        </p>

        <form onSubmit={handleSubmit} className="space-y-4">
          <div className="space-y-1">
            <Label htmlFor="username">Email</Label>
            <Input
              id="username"
              type="email"
              autoComplete="username"
              placeholder="you@example.com"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              required
              disabled={submitting}
            />
          </div>

          <div className="space-y-1">
            <Label htmlFor="password">Password</Label>
            <Input
              id="password"
              type="password"
              autoComplete="current-password"
              placeholder="••••••••"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
              disabled={submitting}
            />
          </div>

          {error && (
            <p className="text-sm text-destructive" role="alert">
              {error}
            </p>
          )}

          <Button type="submit" className="w-full" disabled={submitting}>
            {submitting ? 'Signing in…' : 'Sign in'}
          </Button>
        </form>
      </div>
    </div>
  )
}
