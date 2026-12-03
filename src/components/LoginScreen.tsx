import React, { useState } from 'react';
import { Lock, ShieldCheck } from 'lucide-react';

interface LoginScreenProps {
  needsSetup: boolean;
  envConfigured: boolean;
  storageDriver: string;
  onAuthenticated: (token: string) => void;
}

export const LoginScreen: React.FC<LoginScreenProps> = ({
  needsSetup,
  envConfigured,
  storageDriver,
  onAuthenticated,
}) => {
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    if (password.length < 8 && needsSetup) {
      setError('Password must be at least 8 characters long.');
      return;
    }
    if (needsSetup && password !== confirmPassword) {
      setError('Passwords do not match.');
      return;
    }

    setSubmitting(true);
    try {
      const endpoint = needsSetup ? '/api/auth/setup' : '/api/auth/login';
      const res = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(
          needsSetup ? { password, confirmPassword } : { password },
        ),
      });
      const data = await res.json();
      if (!res.ok) {
        setError(data.error || 'Authentication failed.');
        return;
      }
      if (data.token) {
        onAuthenticated(data.token);
      }
    } catch {
      setError('Network error communicating with scanner server.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <main className="min-h-screen bg-slate-50 flex items-center justify-center px-4 py-12">
      <div className="w-full max-w-md bg-white border border-slate-200 rounded-xl p-8">
        <div className="flex items-center gap-2.5 text-slate-900 font-display font-semibold text-base mb-6">
          <ShieldCheck className="w-5 h-5 text-slate-900" aria-hidden="true" />
          <span>Fabhosted Security</span>
        </div>

        <h1 className="text-2xl font-display font-bold tracking-tight text-slate-900 mb-2">
          {needsSetup ? 'Initial Administrator Setup' : 'Administrator Sign In'}
        </h1>
        <p className="text-sm text-slate-600 mb-6 leading-relaxed">
          {needsSetup
            ? 'Set an administrator password to protect your internal security scanner dashboard and reports.'
            : 'Enter your administrator password to access host diagnostics, chunked scans, and integrity baselines.'}
        </p>

        {error && (
          <div
            role="alert"
            className="mb-5 rounded-lg border border-red-200 bg-red-50 px-3.5 py-2.5 text-sm text-red-700"
          >
            {error}
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label
              htmlFor="admin-password"
              className="block text-sm font-medium text-slate-700 mb-1.5"
            >
              Password
            </label>
            <input
              id="admin-password"
              type="password"
              required
              minLength={needsSetup ? 8 : 1}
              autoComplete={needsSetup ? 'new-password' : 'current-password'}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder={needsSetup ? 'Minimum 8 characters' : 'Enter password'}
              className="w-full rounded-lg border border-slate-300 bg-white px-3.5 py-2.5 text-sm text-slate-900 placeholder:text-slate-400 focus:border-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-900/10"
            />
          </div>

          {needsSetup && (
            <div>
              <label
                htmlFor="admin-confirm-password"
                className="block text-sm font-medium text-slate-700 mb-1.5"
              >
                Confirm Password
              </label>
              <input
                id="admin-confirm-password"
                type="password"
                required
                minLength={8}
                autoComplete="new-password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                placeholder="Re-enter password"
                className="w-full rounded-lg border border-slate-300 bg-white px-3.5 py-2.5 text-sm text-slate-900 placeholder:text-slate-400 focus:border-slate-900 focus:outline-none focus:ring-2 focus:ring-slate-900/10"
              />
            </div>
          )}

          <button
            type="submit"
            disabled={submitting}
            className="w-full inline-flex items-center justify-center gap-2 rounded-lg bg-slate-900 px-4 py-2.5 text-sm font-semibold text-white hover:bg-slate-800 disabled:opacity-60 transition-colors cursor-pointer whitespace-nowrap"
          >
            <Lock className="w-4 h-4" aria-hidden="true" />
            <span>
              {submitting
                ? 'Verifying...'
                : needsSetup
                  ? 'Set Password and Continue'
                  : 'Sign In'}
            </span>
          </button>
        </form>

        <div className="mt-6 pt-5 border-t border-slate-200 text-xs text-slate-500 flex flex-wrap items-center gap-2">
          <span>Storage: {storageDriver}</span>
          <span aria-hidden="true">·</span>
          <span>{envConfigured ? 'Managed via Environment' : 'Local Scrypt Credential Store'}</span>
        </div>
      </div>
    </main>
  );
};
