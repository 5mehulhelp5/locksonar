<?php

declare(strict_types=1);

namespace Kadvora\LockSonar\ThreatFeed\Collector;

use InvalidArgumentException;
use JsonException;
use RuntimeException;

final class CurlHttpClient implements HttpClientInterface
{
    private const MAX_TIMEOUT_SECONDS = 10;
    private const MAX_RESPONSE_BYTES = 20971520; // 20 MB
    private const DEFAULT_USER_AGENT = 'LockSonar-ThreatFeed/1.0 (+https://github.com/kadvora/locksonar)';

    private int $timeoutSeconds;
    private int $connectTimeoutSeconds;

    public function __construct(int $timeoutSeconds = 10, int $connectTimeoutSeconds = 5)
    {
        if ($timeoutSeconds < 1 || $timeoutSeconds > self::MAX_TIMEOUT_SECONDS) {
            throw new InvalidArgumentException(
                sprintf('HTTP timeout must be between 1 and %d seconds.', self::MAX_TIMEOUT_SECONDS)
            );
        }

        if ($connectTimeoutSeconds < 1 || $connectTimeoutSeconds > $timeoutSeconds) {
            throw new InvalidArgumentException(
                sprintf('HTTP connect timeout must be between 1 and %d seconds.', $timeoutSeconds)
            );
        }

        $this->timeoutSeconds = $timeoutSeconds;
        $this->connectTimeoutSeconds = $connectTimeoutSeconds;
    }

    /**
     * @param array<string, string> $headers
     */
    public function get(string $url, array $headers = []): string
    {
        return $this->request('GET', $url, null, $headers);
    }

    /**
     * @param array<string, mixed> $payload
     * @param array<string, string> $headers
     */
    public function postJson(string $url, array $payload, array $headers = []): string
    {
        try {
            $body = json_encode($payload, JSON_THROW_ON_ERROR);
        } catch (JsonException $exception) {
            throw new RuntimeException('Failed to encode JSON request body: ' . $exception->getMessage(), 0, $exception);
        }

        $headers['Content-Type'] = 'application/json';
        $headers['Accept'] = 'application/json';

        return $this->request('POST', $url, $body, $headers);
    }

    /**
     * @param array<string, string> $headers
     */
    private function request(string $method, string $url, ?string $body, array $headers): string
    {
        $trimmedUrl = trim($url);
        if (!str_starts_with($trimmedUrl, 'https://')) {
            throw new InvalidArgumentException(sprintf('Refusing non-HTTPS URL: %s', $trimmedUrl));
        }

        $handle = curl_init($trimmedUrl);
        if ($handle === false) {
            throw new RuntimeException(sprintf('Failed to initialize cURL handle for %s', $trimmedUrl));
        }

        $formattedHeaders = [];
        foreach ($headers as $name => $value) {
            $cleanName = trim(str_replace(["\r", "\n"], '', $name));
            $cleanValue = trim(str_replace(["\r", "\n"], '', $value));
            if ($cleanName !== '') {
                $formattedHeaders[] = sprintf('%s: %s', $cleanName, $cleanValue);
            }
        }

        $responseBody = '';
        $sizeLimitExceeded = false;
        $maxBytes = self::MAX_RESPONSE_BYTES;

        $options = [
            CURLOPT_RETURNTRANSFER => false,
            CURLOPT_TIMEOUT => $this->timeoutSeconds,
            CURLOPT_CONNECTTIMEOUT => $this->connectTimeoutSeconds,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_MAXREDIRS => 0,
            CURLOPT_USERAGENT => self::DEFAULT_USER_AGENT,
            CURLOPT_HTTPHEADER => $formattedHeaders,
            CURLOPT_WRITEFUNCTION => static function (
                mixed $ch,
                string $chunk
            ) use (&$responseBody, &$sizeLimitExceeded, $maxBytes): int {
                $chunkLen = strlen($chunk);
                if (strlen($responseBody) + $chunkLen > $maxBytes) {
                    $sizeLimitExceeded = true;
                    return 0;
                }
                $responseBody .= $chunk;
                return $chunkLen;
            },
        ];

        if (defined('CURLOPT_PROTOCOLS_STR')) {
            $options[CURLOPT_PROTOCOLS_STR] = 'https';
        } elseif (defined('CURLOPT_PROTOCOLS')) {
            $options[CURLOPT_PROTOCOLS] = CURLPROTO_HTTPS;
        }

        if ($method === 'POST') {
            $options[CURLOPT_POST] = true;
            $options[CURLOPT_POSTFIELDS] = $body ?? '';
        }

        curl_setopt_array($handle, $options);

        $executed = curl_exec($handle);
        $error = curl_error($handle);
        $errno = curl_errno($handle);
        $statusCode = (int) curl_getinfo($handle, CURLINFO_RESPONSE_CODE);
        unset($handle);

        if ($sizeLimitExceeded) {
            throw new RuntimeException(
                sprintf('HTTPS %s response from %s exceeded %d bytes.', $method, $trimmedUrl, self::MAX_RESPONSE_BYTES)
            );
        }

        if ($executed === false || $error !== '') {
            throw new RuntimeException(sprintf('HTTPS %s request to %s failed (cURL #%d): %s', $method, $trimmedUrl, $errno, $error));
        }

        if ($statusCode < 200 || $statusCode >= 300) {
            throw new RuntimeException(sprintf('HTTPS %s request to %s returned HTTP %d.', $method, $trimmedUrl, $statusCode));
        }

        return $responseBody;
    }
}
