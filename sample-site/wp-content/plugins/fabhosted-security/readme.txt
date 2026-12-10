=== Fabhosted Security - Malware and Virus Scanner ===
Contributors: fabhosted
Tags: security, malware scanner, file integrity, virus scanner, hardening
Requires at least: 6.0
Tested up to: 6.7
Requires PHP: 8.2
Stable tag: 1.0.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Self-hosted WordPress security scanner with chunked AJAX batches, SHA-256 integrity baselines, glob exclusions, remediation comparison, and WP-Cron automation.

== Description ==

Fabhosted Security scans your WordPress installation (`ABSPATH`) in resumable AJAX batches to avoid shared-hosting PHP timeouts. It automatically excludes its own plugin directory and supports:

* Heuristic PHP and JavaScript malware signatures (`MAL-*`)
* Exposed secrets and backups (`.env`, `.git/config`, `wp-config.php.bak`)
* World-writable permissions (`0777`, `0666`)
* SHA-256 file integrity monitoring (`FIM-MODIFIED`, `FIM-ADDED`, `FIM-DELETED`)
* Scan-to-scan remediation comparison (`New`, `Resolved`, `Unchanged`)
* Email notifications via `wp_mail()` and automated WP-Cron or WP-CLI scans (`wp fabhosted-security scan`)

== Installation ==

1. Download `fabhosted-security-wp-plugin.zip` from the Fabhosted Security console.
2. In WordPress Admin, open **Plugins -> Add New -> Upload Plugin** and upload the ZIP archive.
3. Activate **Fabhosted Security - Malware and Virus Scanner**.
4. Open **Fabhosted Security** in the left WordPress Admin menu to run scans and configure exclusions or alerts.

== Changelog ==

= 1.0.0 =
* Initial WordPress plugin release matching the Fabhosted Security scanner engine.
