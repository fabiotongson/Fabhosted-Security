import React, { useEffect, useState } from 'react';
import { Bell, Mail } from 'lucide-react';
import type { AlertNotificationConfig, AlertTriggerMode } from '../scanner/types';

interface ConfigureAlertsSectionProps {
  notificationConfig: AlertNotificationConfig;
  onSaveNotificationConfig: (
    config: AlertNotificationConfig,
  ) => Promise<{ ok: boolean; error?: string }>;
}

export const ConfigureAlertsSection: React.FC<ConfigureAlertsSectionProps> = ({
  notificationConfig,
  onSaveNotificationConfig,
}) => {
  const [enabled, setEnabled] = useState(notificationConfig.enabled);
  const [recipient, setRecipient] = useState(notificationConfig.recipient);
  const [driver, setDriver] = useState<'mail' | 'smtp'>(notificationConfig.driver);
  const [notifyOn, setNotifyOn] = useState<AlertTriggerMode>(
    notificationConfig.notify_on === 'critical' ? 'critical' : 'completed',
  );
  const [saving, setSaving] = useState(false);
  const [feedback, setFeedback] = useState<{ ok: boolean; message: string } | null>(null);

  useEffect(() => {
    setEnabled(notificationConfig.enabled);
    setRecipient(notificationConfig.recipient);
    setDriver(notificationConfig.driver);
    setNotifyOn(notificationConfig.notify_on === 'critical' ? 'critical' : 'completed');
  }, [notificationConfig]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setFeedback(null);
    const res = await onSaveNotificationConfig({
      ...notificationConfig,
      enabled,
      recipient,
      driver,
      notify_on: notifyOn,
    });
    setSaving(false);
    setFeedback(
      res.ok
        ? { ok: true, message: 'Alert notification settings saved.' }
        : { ok: false, message: res.error || 'Failed to save alert settings.' },
    );
  };

  const savedNotifyLabel =
    notificationConfig.notify_on === 'critical'
      ? 'Critical findings only'
      : 'Completed scans';

  return (
    <form onSubmit={handleSubmit} className="space-y-4">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
        <div className="flex items-center gap-2">
          <Bell className="w-4 h-4 text-slate-700 shrink-0" aria-hidden="true" />
          <h3 className="text-base font-display font-semibold text-slate-900">
            Configure Alerts
          </h3>
        </div>
        <div className="text-xs text-slate-600 font-mono truncate">
          {notificationConfig.enabled
            ? `Active (${savedNotifyLabel}) · ${notificationConfig.recipient}`
            : 'Notifications disabled'}
        </div>
      </div>

      <label
        htmlFor="alerts-enabled-toggle"
        className="flex items-start gap-3 cursor-pointer"
      >
        <input
          id="alerts-enabled-toggle"
          type="checkbox"
          checked={enabled}
          onChange={(e) => {
            setEnabled(e.target.checked);
            setFeedback(null);
          }}
          className="mt-0.5 h-4 w-4 rounded border-slate-300 text-slate-900 focus:ring-slate-900"
        />
        <div>
          <span className="block text-sm font-medium text-slate-900">
            Enable email notifications for completed scans
          </span>
          <span className="block text-xs text-slate-500">
            Mirrors config.php (email_notifications_enabled). Dispatches a scan summary or critical security report when a scan finishes.
          </span>
        </div>
      </label>

      <div className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end">
        <div className="md:col-span-5">
          <label
            htmlFor="alert-email-to"
            className="block text-xs font-medium text-slate-700 mb-1"
          >
            Recipient Email Address
          </label>
          <div className="relative">
            <Mail
              className="w-4 h-4 text-slate-400 pointer-events-none absolute left-3 top-1/2 -translate-y-1/2"
              aria-hidden="true"
            />
            <input
              id="alert-email-to"
              type="email"
              value={recipient}
              onChange={(e) => {
                setRecipient(e.target.value);
                setFeedback(null);
              }}
              placeholder="security@example.com"
              className="w-full rounded-lg border border-slate-300 bg-white pl-9 pr-3 py-2 text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
            />
          </div>
        </div>

        <div className="md:col-span-3">
          <label
            htmlFor="alert-notify-on"
            className="block text-xs font-medium text-slate-700 mb-1"
          >
            Notification Scope
          </label>
          <select
            id="alert-notify-on"
            value={notifyOn}
            onChange={(e) => {
              setNotifyOn(e.target.value === 'critical' ? 'critical' : 'completed');
              setFeedback(null);
            }}
            className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
          >
            <option value="completed">Every completed scan</option>
            <option value="critical">Critical alerts only</option>
          </select>
        </div>

        <div className="md:col-span-2">
          <label
            htmlFor="alert-mail-driver"
            className="block text-xs font-medium text-slate-700 mb-1"
          >
            Mailer Driver
          </label>
          <select
            id="alert-mail-driver"
            value={driver}
            onChange={(e) => {
              setDriver(e.target.value === 'smtp' ? 'smtp' : 'mail');
              setFeedback(null);
            }}
            className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
          >
            <option value="mail">PHP mail()</option>
            <option value="smtp">SMTP (TLS)</option>
          </select>
        </div>

        <div className="md:col-span-2">
          <button
            type="submit"
            disabled={saving}
            className="w-full rounded-lg border border-slate-900 bg-slate-900 px-3.5 py-2 text-sm font-semibold text-white hover:bg-slate-800 disabled:opacity-60 transition-colors cursor-pointer whitespace-nowrap shrink-0"
          >
            {saving ? 'Saving...' : 'Save Alert Config'}
          </button>
        </div>
      </div>

      {feedback && (
        <p
          className={`text-xs ${feedback.ok ? 'text-slate-600' : 'text-red-700'}`}
          role={feedback.ok ? 'status' : 'alert'}
        >
          {feedback.message}
        </p>
      )}
    </form>
  );
};
