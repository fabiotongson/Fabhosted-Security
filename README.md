# Fabhosted Security - Malware and Virus Scanner

A universal, self-hosted internal website security scanner built in **PHP 8.2+** with **SQLite** and an **automatic JSON file fallback**. Designed for site owners, developers, and agencies running anything from restricted **cPanel / DirectAdmin shared hosting** to root-level **Linux VPS servers** (Apache, LiteSpeed, or Nginx).

This repository includes:
1. **`php-scanner/`** — The complete, zero-dependency, self-hosted PHP 8.2+ scanner ready to drop onto any web server.
2. **`sample-site/wp-content/plugins/fabhosted-security/`** — An **installable WordPress plugin** edition built inside the sample site tree, ready to upload via **Plugins → Add New → Upload Plugin** (downloadable as `fabhosted-security-wp-plugin.zip`).
3. **Interactive Web Console (`src/` + `server.ts`)** — A local dashboard preview and bundle explorer where you can run chunked scans against `sample-site/`, toggle Shared vs. VPS profiles, analyze scan trends, compare findings across scan jobs, and download `php-scanner/` (`.tar.gz`) or the WordPress plugin (`.zip`).

---

## Features

- **Automatic Environment Capability Detector**
  - Inspects `disable_functions` (`shell_exec`, `proc_open`, `exec`), OS user and POSIX UID privileges, `memory_limit`, and `max_execution_time`.
  - Probes for CLI security tools (`clamscan`, `wp-cli`).
  - Automatically displays and operates in **`Shared/Safe Mode`** or **`VPS/Elevated Mode`**.
- **System Health Telemetry & Auto-Refresh**
  - Displays disk free/used capacity, system RAM, PHP version, and active extension checks.
  - Includes an **Auto-refresh** toggle switch in the Overview view that automatically polls the health status API every 30 seconds while the page is active and visible.
- **SQLite + Automatic JSON File Fallback**
  - Uses `PDO` SQLite (`storage/fabhosted_security.sqlite`) with WAL mode when `pdo_sqlite` is enabled.
  - Seamlessly switches to atomic JSON file storage (`storage/*.json`) if `pdo_sqlite` is disabled on your host.
- **Chunked AJAX Scanner Engine & Custom Glob Exclusions**
  - Scans directories recursively in configurable batches (**150 files per request** by default) and saves cursor state between requests so shared hosting PHP timeouts (`max_execution_time`) don't interrupt large sites.
  - Automatically excludes the scanner's own directory from scans, and lets you define custom glob exclusion patterns (such as `node_modules/*`, `cache/*.tmp`, `*.log`) on the Overview page.
- **Core Security Detection Modules**
  - **SHA-256 File Integrity Monitoring (FIM):** Takes a cryptographic baseline snapshot of your files and alerts on modified (`FIM-MODIFIED`), newly added (`FIM-ADDED`), or deleted (`FIM-DELETED`) files.
  - **Malware & Obfuscation Heuristics:** Scans PHP, JS, HTML, and `.htaccess` files for suspicious patterns including `eval(base64_decode(...))`, `gzinflate`, `str_rot13`, hex-escaped payloads (`\x..`), deprecated `preg_replace` `/e` execution, superglobal sinks, and packed JavaScript loaders.
  - **Unsafe File Permissions:** Flags world-writable files (`0777`, `0666`) that allow unauthorized local modifications.
  - **Exposed Sensitive Files:** Detects `.env`, `.git/config`, `wp-config.php.bak`, SQL dumps, `phpinfo.php`, and `.htpasswd` left in web-accessible folders.
- **Interactive Findings Triage & Remediation Diffing**
  - Colored severity status badges (`Critical`, `High`, `Medium`, `Info`), instant search filtering, category filters, and severity-level filters inside **Scan Findings**.
  - Compare any completed scan against an earlier `scan_id` to highlight **New**, **Resolved**, and **Unchanged** issues.
- **Scan Analytics**
  - Dedicated **Scan Analytics** tab visualizing threat counts across the last 10 scan jobs using an interactive Recharts trend chart.
- **Optional VPS ClamAV Hook**
  - When `shell_exec` and `clamscan` are available, unlocks a toggle to run a targeted ClamAV sweep on directories flagged during the heuristic scan.
- **Configurable Email Alerts (`Configure Alerts`)**
  - Configure completed-scan email alerts and custom recipient addresses directly in the dashboard settings area (persisted in `notificationConfig`) or in `php-scanner/config.php` (`email_notifications_enabled`).
  - Supports both native PHP `mail()` and a built-in, zero-dependency SMTP client (TLS / STARTTLS / SSL + `AUTH LOGIN`) — no Composer required.
- **Installable WordPress Plugin Sample**
  - Included under `sample-site/wp-content/plugins/fabhosted-security/` with chunked `wp-admin` AJAX scans, `wp_options` persistence, WP-Cron scheduling, WP-CLI commands (`wp fabhosted-security scan` and `wp fabhosted-security baseline`), `wp_mail()` notifications, and clean uninstall cleanup.
- **Hardened Single-Page Dashboard, Exports & Cron Generator**
  - Protected by a login screen with salted cryptographic password hashing (`password_hash()` in PHP, `scrypt` in Node), `HttpOnly` / strict session controls, CSRF validation, and `.htaccess` / Nginx deny rules.
  - Export full scan reports as **JSON** or formula-safe **CSV**.
  - Includes a **Cron Schedule** generator tab and a CLI-only `scanner.php --cron` runner for automated recurring VPS scans via `crontab`.

---

## Requirements

### For the Self-Hosted PHP Scanner (`php-scanner/`)
- **PHP 8.2 or newer**
- **Web Server:** Apache, LiteSpeed, or Nginx
- **Optional Extensions / Tools:**
  - `pdo_sqlite` (recommended; falls back to JSON files automatically if missing)
  - `posix` extension (optional; improves OS user/UID reporting)
  - `clamscan` (optional; enables the VPS ClamAV hook)

### For the Local Interactive Console (Optional)
- **Node.js 20+** (Node 22 recommended)

---

## Installation Guide

### Option 1: Shared Hosting (cPanel / DirectAdmin — No SSH Needed)

1. **Download the scanner files**
   - Clone this repository or download the `php-scanner/` folder (you can also download `fabhosted-security-php.tar.gz` from the **PHP 8.2+ Source & Deploy** tab if running the local preview).
2. **Upload to your website**
   - Open cPanel **File Manager** (or connect via FTP/SFTP).
   - Inside `public_html/` (or your site's document root), create a folder with a non-obvious name, for example `public_html/fabhosted-security/`.
   - Upload the contents of `php-scanner/` into that folder so `index.php` is at `public_html/fabhosted-security/index.php`.
3. **Check `storage/` permissions**
   - Ensure `public_html/fabhosted-security/storage/` is writable by PHP (`0750` or `0755`). Never use `0777`.
4. **Recommended: Move `config.php` outside `public_html`**
   - Move `public_html/fabhosted-security/config.php` one folder up to `public_html/../fabhosted-config.php` (your home directory, outside public web access).
   - `index.php` automatically checks for `../fabhosted-config.php` before falling back to the local `config.php`.
5. **Create your administrator password**
   - Visit `https://yourdomain.com/fabhosted-security/` in your browser.
   - On first visit, you will be asked to set an administrator password (minimum 8 characters).

---

### Option 2: Linux VPS (Apache, LiteSpeed, or Nginx)

1. **Place the scanner in your web root**
   ```bash
   sudo cp -r php-scanner /var/www/html/fabhosted-security
   sudo chown -R www-data:www-data /var/www/html/fabhosted-security
   sudo chmod 750 /var/www/html/fabhosted-security/storage
   ```
   *(Replace `www-data` with `nginx`, `apache`, or your PHP-FPM pool user as appropriate.)*

2. **Apply Web Server Hardening**
   - **Apache / LiteSpeed:** The included `.htaccess` files automatically block direct HTTP access to `config.php`, `src/`, and `storage/`. Verify `AllowOverride All` is enabled in your VirtualHost.
   - **Nginx:** Nginx ignores `.htaccess` files. Copy the rules from `php-scanner/nginx.conf.example` into your site's `server { ... }` block (updating the path prefix if you renamed the folder) and reload Nginx:
     ```nginx
     location ~* ^/fabhosted-security/(config\.php|scanner\.php|src/|storage/|README\.md) {
         deny all;
         return 403;
     }

     location ~* ^/fabhosted-security/storage/.*\.(sqlite|sqlite-wal|sqlite-shm|json)$ {
         deny all;
         return 403;
     }
     ```
     ```bash
     sudo nginx -t && sudo systemctl reload nginx
     ```

3. **Optional: Enable ClamAV**
   ```bash
   sudo apt update && sudo apt install -y clamav
   sudo freshclam
   ```
   Once installed (and `shell_exec` is enabled in `php.ini`), Fabhosted Security automatically switches to **`VPS/Elevated Mode`** and enables the ClamAV toggle in the dashboard.

4. **Sign in & set your password**
   - Navigate to `https://yourdomain.com/fabhosted-security/` and complete the initial password setup.

---

### Option 3: Installable WordPress Plugin (Part of `sample-site/`)

The repository includes an installable WordPress 6.0+ / PHP 8.2+ plugin at `sample-site/wp-content/plugins/fabhosted-security/`.

1. **Get the installable ZIP**
   - From the local console's **PHP 8.2+ Source & Deploy** tab, switch to **WordPress Plugin** and click **Download WordPress Plugin (.zip)** (`fabhosted-security-wp-plugin.zip`).
   - Or zip the `sample-site/wp-content/plugins/fabhosted-security` directory directly so the top-level folder inside the archive is `fabhosted-security/`.
2. **Install in WordPress**
   - Log in to **wp-admin → Plugins → Add New → Upload Plugin**, choose `fabhosted-security-wp-plugin.zip`, click **Install Now**, and **Activate Plugin**.
   - Alternatively, copy `sample-site/wp-content/plugins/fabhosted-security/` directly into your WordPress site's `wp-content/plugins/` directory.
3. **Run Scans, Diffs & Automation**
   - Open **wp-admin → Fabhosted Security** to view environment capabilities, system health (with 30s auto-refresh), custom glob exclusions, chunked AJAX scans, remediation diffing against prior `scan_id`s, SHA-256 baseline snapshots, and WP-Cron schedules.
   - On servers with WP-CLI, run scans or refresh baselines from the terminal:
     ```bash
     wp fabhosted-security scan --batch-size=150
     wp fabhosted-security baseline
     ```

---

### Option 4: Running the Local Interactive Preview (Node.js)

If you want to try the dashboard locally against the included `sample-site/` fixtures or browse and download either the standalone PHP bundle or the WordPress plugin `.zip`:

```bash
npm install
npm run dev
```
Open `http://localhost:3000` in your browser and set your initial password (or set `SCANNER_ADMIN_PASSCODE` in `.env`).

---

## How-To Guides

### 1. How to Run a Security Scan Without Timing Out
1. Log in to the Fabhosted Security dashboard.
2. Check the **Environment Capability Detector** panel at the top to see whether your server is running in `Shared/Safe Mode` or `VPS/Elevated Mode`, and which storage driver (`SQLite (PDO)` or `JSON File Fallback`) is active.
3. Under **Files Per Request (Batch Size)**, leave the default `150` for normal sites.
   - **Tip for strict shared hosts:** If you see a `504 Gateway Timeout` or `500` error during a scan, lower the batch size to `50` or `25`. Because the scanner saves its cursor offset after every batch, smaller chunks safely finish even on 30-second PHP execution limits.
4. Click **Start Chunked Scan** and keep the tab open until the progress bar reaches `100%`.

### 2. How to Set Up SHA-256 File Integrity Monitoring (FIM)
File Integrity Monitoring lets you detect silent file edits, newly dropped backdoors, or deleted core files.
1. Run an initial scan and confirm your site is clean.
2. Click **Update SHA-256 Baseline** (or open the **SHA-256 Integrity** tab in the console). This hashes every file under `scan_root` and stores the snapshot.
3. On future scans, Fabhosted Security compares every file against that snapshot:
   - `FIM-MODIFIED` (**High**): An existing file's contents changed.
   - `FIM-ADDED` (**Medium**): A new file appeared since the last snapshot.
   - `FIM-DELETED` (**Medium**): A tracked file was removed.
4. **Important:** Whenever you legitimately update WordPress, plugins, themes, or deploy new code, click **Update SHA-256 Baseline** again so your baseline stays current.

### 3. How to Configure Alerts & Email Notifications
In the local console (**Overview → Configure Alerts**), toggle email notifications on completed scans and customize the recipient address directly from the UI. On a standalone PHP deployment, you can also configure alerts in `config.php`:

1. Open `php-scanner/config.php` (or `../fabhosted-config.php` if moved above `public_html`).
2. Set `'email_notifications_enabled' => true` and enter your email address:
   ```php
   'email_notifications_enabled' => true,
   'alert_email_to' => 'alerts@yourdomain.com',
   'alert_email_from' => 'scanner@yourdomain.com',
   ```
3. Choose your mail transport:
   - **Shared Hosting / Server with Sendmail or Postfix:** Leave `'mail_driver' => 'mail'`.
   - **External SMTP (Gmail App Password, Postmark, Mailgun, Brevo, Amazon SES):** Set `'mail_driver' => 'smtp'` and fill in your credentials:
     ```php
     'mail_driver' => 'smtp',
     'smtp' => [
         'host' => 'smtp.example.com',
         'port' => 587,
         'encryption' => 'tls', // 'tls' for port 587, 'ssl' for port 465
         'username' => 'apikey-or-user',
         'password' => 'your-smtp-password',
     ],
     ```
4. When any scan finishes with one or more `Critical` findings, Fabhosted Security sends a single consolidated plain-text report listing the scan ID, mode, and each critical rule/path.

### 4. How to Export Reports (JSON & CSV)
After a scan completes:
- Click **Export JSON** for a machine-readable report including environment metadata, scan details, and full finding records.
- Click **Export CSV** for a spreadsheet-ready report (all cells are automatically protected against Excel/Sheets formula injection).

### 5. How to Fix Common Findings
- **`PERM-0777` (Unsafe permissions):** Change file permissions to `0644` and directory permissions to `0755` via File Manager or `chmod 0644 <file>`.
- **`EXP-ENV` / `EXP-GIT-CONFIG` / `EXP-WP-BACKUP`:** Delete leftover `.bak` / `.sql` files from public folders, block `.git` and `.env` in Apache/Nginx, or move `.env` above your web root.
- **`MAL-*` (Malware heuristics):** Inspect the flagged file and line number carefully. Note that legitimate caching or minifier plugins occasionally use `base64_decode` or `eval`; verify against known-clean source before deleting.

### 6. How to Reset Your Admin Password
- **If using `storage/` auth:** Delete `storage/auth.json` (JSON mode) or remove the `admin_password_hash` row from `settings` in `storage/fabhosted_security.sqlite`, then refresh the login page to set a new password.
- **If hardcoded in `config.php`:** Generate a new hash using PHP CLI and paste it into `'admin_password_hash'`:
  ```bash
  php -r "echo password_hash('YourNewStrongPassword!', PASSWORD_DEFAULT) . PHP_EOL;"
  ```

### 7. How to Schedule Automated Recurring Scans (VPS Crontab)
1. Open the **Cron Schedule** tab in the dashboard.
2. Pick a schedule preset (`Hourly`, `Every 6 Hours`, `Daily`, `Weekly`, or `Custom`), confirm your PHP CLI binary path (e.g., `/usr/bin/php`), and set your scanner directory on the server.
3. Copy the generated `crontab` line (or one-step install command), connect to your VPS via SSH, and add it with `crontab -e`:
   ```bash
   0 2 * * * /usr/bin/php /var/www/html/fabhosted-security/scanner.php --cron --batch-size=150 >> /var/log/fabhosted-scan.log 2>&1
   ```
   `scanner.php` automatically rejects HTTP web requests (`403 Forbidden`), processes all batches in CLI mode, triggers email alerts if Critical issues appear, and exits with code `0` (clean) or `2` (critical alerts detected).

---

## Folder Structure

```text
├── php-scanner/                           # Self-hosted PHP 8.2+ scanner package
│   ├── index.php                          # Entry point, login, CSRF/AJAX router & UI
│   ├── scanner.php                        # CLI-only cron runner (`php scanner.php --cron`)
│   ├── config.php                         # Guarded config (scan root, batch size, mailer)
│   ├── .htaccess                          # Apache/LiteSpeed rules protecting src/ & storage/
│   ├── nginx.conf.example                 # Nginx location deny snippet
│   ├── README.md                          # Standalone PHP bundle quickstart
│   ├── assets/
│   │   ├── app.js                         # Chunked AJAX loop & UI controller
│   │   └── styles.css                     # Single-page dashboard styles
│   ├── src/
│   │   ├── CapabilityDetector.php         # Detects PHP limits, disable_functions, CLI tools
│   │   ├── StorageInterface.php           # Storage abstraction
│   │   ├── SqliteStorage.php              # Primary PDO SQLite backend
│   │   ├── JsonStorage.php                # Automatic atomic JSON fallback
│   │   ├── ScannerEngine.php              # Chunked queue processor & cursor manager
│   │   ├── Mailer.php                     # Critical alert emailer (mail() & SMTP)
│   │   ├── Exporter.php                   # JSON & CSV report exporter
│   │   ├── Detectors/
│   │   │   ├── IntegrityDetector.php      # SHA-256 baseline diffing
│   │   │   ├── MalwareSignatureDetector.php # Obfuscated PHP/JS regex signatures
│   │   │   ├── PermissionDetector.php     # 0777 & world-writable checks
│   │   │   └── ExposedFileDetector.php    # .env, .git/config, backup file checks
│   │   └── Hooks/
│   │       └── ClamAvHook.php             # Optional VPS ClamAV directory sweep
│   └── storage/
│       ├── .htaccess                      # Denies HTTP access to database/JSON files
│       └── .gitkeep
├── sample-site/                           # Safe test fixtures & WordPress sample structure
│   └── wp-content/
│       └── plugins/
│           └── fabhosted-security/        # Installable WordPress plugin sample
│               ├── fabhosted-security.php # WP bootstrap, WP-Cron hook & WP-CLI command
│               ├── uninstall.php          # Clean removal of options & scheduled events
│               ├── readme.txt             # Standard WordPress plugin readme
│               ├── assets/
│               │   ├── admin.css          # Admin page & badge styles
│               │   └── admin.js           # Chunked wp-ajax scanner, filters & diff UI
│               └── includes/
│                   ├── class-admin-page.php          # Menu page & nonce-checked AJAX API
│                   ├── class-capability-detector.php # PHP/OS capability & health checks
│                   ├── class-detectors.php           # Malware, exposed, perms & FIM rules
│                   └── class-scanner-engine.php      # Chunked scan runner, alerts & history
├── src/                                   # React dashboard & TypeScript scanner mirror
└── server.ts                              # Express API, TAR/ZIP packagers & Vite server
```

---

## Troubleshooting

- **Why does the dashboard say `Shared/Safe Mode` on my VPS?**
  Check your `php.ini` `disable_functions` directive. If `shell_exec` is disabled or `clamscan` is not installed and the PHP process runs as a non-root user (like `www-data`), Fabhosted Security safely stays in `Shared/Safe Mode`. All core scanners (SHA-256 FIM, malware heuristics, permissions, exposed files) still run normally.
- **Why does it say `JSON File Fallback` instead of `SQLite (PDO)`?**
  Your PHP installation does not have the `pdo_sqlite` extension enabled (or `storage/` could not initialize SQLite). No action is required—Fabhosted Security automatically persists scans, baselines, and credentials in `storage/*.json`.
- **I can access `config.php` directly in my browser!**
  Even if `.htaccess` or Nginx rules are misconfigured, `config.php` starts with a `FABHOSTED_SCANNER_ENTRY` guard that immediately returns HTTP `403 Forbidden`. Still, always configure Nginx using `nginx.conf.example` or move `config.php` outside `public_html` as `../fabhosted-config.php`.
