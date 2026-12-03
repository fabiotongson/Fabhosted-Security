# Fabhosted Security - Malware and Virus Scanner

Self-hosted internal website malware and virus scanner in PHP 8.2+ for both restricted shared hosting (cPanel / DirectAdmin) and root-level Linux VPS setups (Apache, LiteSpeed, or Nginx).

## Features

- **Environment Capability Detector:** Detects `disable_functions`, POSIX UID privileges, memory/timeout limits, `pdo_sqlite`, and CLI tools (`clamscan`, `wp`), switching automatically between `Shared/Safe Mode` and `VPS/Elevated Mode`.
- **SQLite + JSON Fallback:** Uses `PDO` SQLite when available and automatically falls back to atomic JSON files if `pdo_sqlite` is disabled.
- **Chunked AJAX Scanner:** Processes files in configurable batches (default `150` files/request) with saved cursor state to prevent PHP timeouts on shared hosting.
- **4 Core Detection Modules:** SHA-256 File Integrity Monitoring, heuristic PHP/JS malware signatures, `0777` world-writable permission checks, and exposed sensitive files (`.env`, `.git/config`, `wp-config.php.bak`).
- **VPS ClamAV Hook:** Optional toggle to run `clamscan` on flagged directories when `shell_exec` and `clamscan` are available.
- **Critical Alert Mailer:** Optional PHP `mail()` or pure-PHP SMTP notifications whenever a scan detects `Critical` findings.
- **Protected Dashboard & Exports:** Password-protected login screen, automatic self-directory exclusion, and JSON/CSV report exports.

## Quick Installation

1. Upload the `php-scanner/` folder to a subfolder in your web root (e.g. `public_html/fabhosted-security/`).
2. Make sure `storage/` is writable by PHP (`0750` or `0755`).
3. **Optional hardening:** Move `config.php` one directory above `public_html` and rename it `fabhosted-config.php` (`index.php` loads `../fabhosted-config.php` automatically).
4. **Nginx users:** Copy the `location` deny rules from `nginx.conf.example` into your Nginx `server {}` block and reload Nginx.
5. Open `https://yourdomain.com/fabhosted-security/` in your browser to create your administrator password and run your first scan.

## Enabling Critical Email Alerts

Edit `config.php` (or `../fabhosted-config.php`):

```php
'email_notifications_enabled' => true,
'alert_email_to' => 'security@yourdomain.com',
'alert_email_from' => 'scanner@yourdomain.com',
'mail_driver' => 'mail', // or 'smtp'
```

For full documentation, see the root `README.md`.

## Automated Cron Scanning (VPS)

Run `scanner.php` from CLI or crontab (HTTP access to `scanner.php` is blocked):

```bash
0 2 * * * /usr/bin/php /var/www/html/fabhosted-security/scanner.php --cron --batch-size=150 >> /var/log/fabhosted-scan.log 2>&1
```

