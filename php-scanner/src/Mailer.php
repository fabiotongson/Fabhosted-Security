<?php
declare(strict_types=1);

namespace FabhostedSecurity;

if (!defined('FABHOSTED_SCANNER_ENTRY')) {
    http_response_code(403);
    exit('Direct access forbidden.');
}

final class Mailer
{
    /** @var array<string, mixed> */
    private array $config;

    /**
     * @param array<string, mixed> $config
     */
    public function __construct(array $config)
    {
        $this->config = $config;
    }

    public function isEnabled(): bool
    {
        return !empty($this->config['email_notifications_enabled']);
    }

    public function getRecipient(): string
    {
        return $this->sanitizeHeader((string) ($this->config['alert_email_to'] ?? ''));
    }

    /**
     * Dispatches an email notification when Critical findings occur or when configured for every completed scan.
     *
     * @param array<string, mixed> $job
     * @param array<int, array<string, mixed>> $findings
     * @param array<string, mixed> $capabilities
     * @return array<string, mixed>
     */
    public function sendCriticalAlert(array $job, array $findings, array $capabilities): array
    {
        $criticalFindings = array_values(array_filter(
            $findings,
            static fn(array $f): bool => strtolower((string) ($f['severity'] ?? '')) === 'critical'
        ));
        $criticalCount = count($criticalFindings);
        $notifyOn = strtolower((string) ($this->config['email_notify_on'] ?? 'completed')) === 'critical'
            ? 'critical'
            : 'completed';
        $recipient = $this->getRecipient();
        $enabled = $this->isEnabled();
        $driver = strtolower((string) ($this->config['mail_driver'] ?? 'mail'));

        if ($notifyOn === 'critical' && $criticalCount === 0) {
            return [
                'enabled' => $enabled,
                'triggered' => false,
                'sent' => false,
                'driver' => $driver,
                'recipient' => $recipient,
                'critical_count' => 0,
                'message' => 'No critical findings triggered.',
                'sent_at' => null,
            ];
        }

        if (!$enabled) {
            return [
                'enabled' => false,
                'triggered' => true,
                'sent' => false,
                'driver' => $driver,
                'recipient' => $recipient,
                'critical_count' => $criticalCount,
                'message' => 'Email notifications are disabled in config.php.',
                'sent_at' => null,
            ];
        }

        if ($recipient === '' || filter_var($recipient, FILTER_VALIDATE_EMAIL) === false) {
            return [
                'enabled' => true,
                'triggered' => true,
                'sent' => false,
                'driver' => $driver,
                'recipient' => $recipient,
                'critical_count' => $criticalCount,
                'message' => 'Invalid or empty alert_email_to address in config.php.',
                'sent_at' => null,
            ];
        }

        $fromRaw = (string) ($this->config['alert_email_from'] ?? 'fabhosted-security@localhost');
        $from = $this->sanitizeHeader($fromRaw);
        if ($from === '' || filter_var($from, FILTER_VALIDATE_EMAIL) === false) {
            $from = 'fabhosted-security@localhost';
        }

        $scanId = $this->sanitizeHeader((string) ($job['scan_id'] ?? 'unknown'));
        $host = $this->sanitizeHeader((string) ($_SERVER['HTTP_HOST'] ?? gethostname() ?: 'localhost'));
        $isCompletedSummary = $notifyOn === 'completed' && $criticalCount === 0;

        $subject = $isCompletedSummary
            ? $this->sanitizeHeader(sprintf(
                '[Fabhosted Security] Scan Completed (%d finding(s)) on %s (%s)',
                count($findings),
                $host,
                $scanId
            ))
            : $this->sanitizeHeader(sprintf(
                '[Fabhosted Security CRITICAL] %d Critical Alert(s) on %s (%s)',
                $criticalCount,
                $host,
                $scanId
            ));

        $reportFindings = $isCompletedSummary ? $findings : $criticalFindings;
        $body = $this->buildReportBody(
            $job,
            $reportFindings,
            $capabilities,
            $host,
            $isCompletedSummary ? 'COMPLETED SCAN SUMMARY REPORT' : 'CRITICAL MALWARE & VIRUS ALERT REPORT',
            $criticalCount
        );

        try {
            $dispatched = $driver === 'smtp'
                ? $this->sendViaSmtp($from, $recipient, $subject, $body)
                : $this->sendViaPhpMail($from, $recipient, $subject, $body);

            return [
                'enabled' => true,
                'triggered' => true,
                'sent' => $dispatched,
                'driver' => $driver,
                'recipient' => $recipient,
                'critical_count' => $criticalCount,
                'message' => $dispatched
                    ? sprintf('%s sent to %s via %s.', $isCompletedSummary ? 'Scan completion report' : 'Critical alert report', $recipient, $driver)
                    : sprintf('Mail transport (%s) returned false.', $driver),
                'sent_at' => $dispatched ? gmdate('c') : null,
            ];
        } catch (\Throwable $e) {
            return [
                'enabled' => true,
                'triggered' => true,
                'sent' => false,
                'driver' => $driver,
                'recipient' => $recipient,
                'critical_count' => $criticalCount,
                'message' => 'Mail delivery failed: ' . $e->getMessage(),
                'sent_at' => null,
            ];
        }
    }

    /**
     * @param array<string, mixed> $job
     * @param array<int, array<string, mixed>> $findings
     * @param array<string, mixed> $capabilities
     */
    private function buildReportBody(
        array $job,
        array $findings,
        array $capabilities,
        string $host,
        string $modeLabel = 'CRITICAL MALWARE & VIRUS ALERT REPORT',
        ?int $criticalCount = null
    ): string {
        $critCount = $criticalCount ?? count($findings);
        $lines = [
            'FABHOSTED SECURITY - ' . $modeLabel,
            str_repeat('=', 56),
            'Host:           ' . $host,
            'Scan ID:        ' . (string) ($job['scan_id'] ?? ''),
            'Target Root:    ' . (string) ($job['scan_root'] ?? ''),
            'Active Mode:    ' . (string) ($capabilities['active_mode'] ?? 'unknown'),
            'Storage Driver: ' . (string) ($capabilities['storage_driver'] ?? 'unknown'),
            'Total Findings: ' . count($findings),
            'Critical Hits:  ' . $critCount,
            'Timestamp UTC:  ' . gmdate('c'),
            '',
            count($findings) > 0 ? 'FINDINGS SUMMARY' : 'SCAN STATUS',
            str_repeat('-', 56),
        ];

        if ($findings === []) {
            $lines[] = 'No threats, malware signatures, unsafe permissions, or integrity drift were detected.';
            return implode("\r\n", $lines);
        }

        $limit = 50;
        foreach (array_slice($findings, 0, $limit) as $idx => $finding) {
            $loc = (string) ($finding['file_path'] ?? '');
            if (!empty($finding['line_number'])) {
                $loc .= ':' . $finding['line_number'];
            }
            $lines[] = sprintf(
                '%d. [%s] %s (%s)',
                $idx + 1,
                (string) ($finding['rule_id'] ?? 'RULE'),
                (string) ($finding['title'] ?? 'Alert'),
                (string) ($finding['category'] ?? 'scan')
            );
            $lines[] = '   Path:   ' . $loc;
            if (!empty($finding['file_perms'])) {
                $lines[] = '   Mode:   ' . (string) $finding['file_perms'];
            }
            $lines[] = '   Detail: ' . (string) ($finding['detail'] ?? '');
            $lines[] = '';
        }

        if (count($findings) > $limit) {
            $lines[] = sprintf('... and %d additional findings. Export JSON/CSV from the dashboard for the full report.', count($findings) - $limit);
        }

        return implode("\r\n", $lines);
    }

    private function sendViaPhpMail(string $from, string $to, string $subject, string $body): bool
    {
        if (!function_exists('mail')) {
            return false;
        }
        $headers = implode("\r\n", [
            'From: Fabhosted Security <' . $from . '>',
            'Reply-To: ' . $from,
            'MIME-Version: 1.0',
            'Content-Type: text/plain; charset=UTF-8',
            'X-Mailer: Fabhosted-Security/1.0',
        ]);
        return @mail($to, $subject, $body, $headers);
    }

    private function sendViaSmtp(string $from, string $to, string $subject, string $body): bool
    {
        $smtp = is_array($this->config['smtp'] ?? null) ? $this->config['smtp'] : [];
        $host = (string) ($smtp['host'] ?? '');
        $port = (int) ($smtp['port'] ?? 587);
        $encryption = strtolower((string) ($smtp['encryption'] ?? 'tls'));
        $username = (string) ($smtp['username'] ?? '');
        $password = (string) ($smtp['password'] ?? '');

        if ($host === '') {
            throw new \RuntimeException('SMTP host is not configured.');
        }

        $remote = ($encryption === 'ssl' ? 'ssl://' : 'tcp://') . $host . ':' . $port;
        $socket = @stream_socket_client($remote, $errno, $errstr, 10);
        if (!is_resource($socket)) {
            throw new \RuntimeException(sprintf('SMTP connection failed (%d: %s)', $errno, $errstr));
        }

        stream_set_timeout($socket, 10);

        try {
            $this->expectSmtpCode($socket, 220);
            $ehloHost = preg_replace('/[^a-zA-Z0-9.-]/', '', gethostname() ?: 'localhost') ?: 'localhost';
            $this->smtpWrite($socket, 'EHLO ' . $ehloHost);
            $this->expectSmtpCode($socket, 250);

            if ($encryption === 'tls') {
                $this->smtpWrite($socket, 'STARTTLS');
                $this->expectSmtpCode($socket, 220);
                if (!stream_socket_enable_crypto($socket, true, STREAM_CRYPTO_METHOD_TLS_CLIENT)) {
                    throw new \RuntimeException('Unable to negotiate STARTTLS.');
                }
                $this->smtpWrite($socket, 'EHLO ' . $ehloHost);
                $this->expectSmtpCode($socket, 250);
            }

            if ($username !== '') {
                $this->smtpWrite($socket, 'AUTH LOGIN');
                $this->expectSmtpCode($socket, 334);
                $this->smtpWrite($socket, base64_encode($username));
                $this->expectSmtpCode($socket, 334);
                $this->smtpWrite($socket, base64_encode($password));
                $this->expectSmtpCode($socket, 235);
            }

            $this->smtpWrite($socket, 'MAIL FROM:<' . $from . '>');
            $this->expectSmtpCode($socket, 250);
            $this->smtpWrite($socket, 'RCPT TO:<' . $to . '>');
            $this->expectSmtpCode($socket, 250);
            $this->smtpWrite($socket, 'DATA');
            $this->expectSmtpCode($socket, 354);

            $safeBody = preg_replace('/^\./m', '..', $body) ?? $body;
            $message = implode("\r\n", [
                'From: Fabhosted Security <' . $from . '>',
                'To: <' . $to . '>',
                'Subject: ' . $subject,
                'Date: ' . gmdate('r'),
                'MIME-Version: 1.0',
                'Content-Type: text/plain; charset=UTF-8',
                '',
                $safeBody,
                '.',
            ]);

            $this->smtpWrite($socket, $message);
            $this->expectSmtpCode($socket, 250);
            $this->smtpWrite($socket, 'QUIT');
            return true;
        } finally {
            fclose($socket);
        }
    }

    /**
     * @param resource $socket
     */
    private function smtpWrite($socket, string $line): void
    {
        fwrite($socket, $line . "\r\n");
    }

    /**
     * @param resource $socket
     */
    private function expectSmtpCode($socket, int $expectedCode): void
    {
        $response = '';
        while (($line = fgets($socket, 515)) !== false) {
            $response .= $line;
            if (strlen($line) < 4 || $line[3] === ' ') {
                break;
            }
        }
        $code = (int) substr($response, 0, 3);
        if ($code !== $expectedCode) {
            throw new \RuntimeException(sprintf('Unexpected SMTP response (%d): %s', $code, trim($response)));
        }
    }

    private function sanitizeHeader(string $value): string
    {
        return trim(str_replace(["\r", "\n", "\0"], '', $value));
    }
}
