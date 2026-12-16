<?php

declare(strict_types=1);

namespace Kadvora\LockSonar\ThreatFeed\Collector;

use InvalidArgumentException;
use JsonException;
use RuntimeException;

final class CurlHttpClient implements HttpClientInterface
{
    private const MAX_TIMEOUT_SECONDS = 10;
    private const DEFAULT_USER_AGENT = 'LockSonar-ThreatFeed/1.0 (+https://locksonar.kadvora.dev)';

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
        if (!str_starts_with($url, 'https://')) {
            throw new InvalidArgumentException(sprintf('Refusing non-HTTPS URL: %s', $url));
        }

        $handle = curl_init($url);
        if ($handle === false) {
            throw new RuntimeException(sprintf('Failed to initialize cURL handle for %s', $url));
        }

        $formattedHeaders = [];
        foreach ($headers as $name => $value) {
            $formattedHeaders[] = sprintf('%s: %s', $name, $value);
        }

        $options = [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => $this->timeoutSeconds,
            CURLOPT_CONNECTTIMEOUT => $this->connectTimeoutSeconds,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_USERAGENT => self::DEFAULT_USER_AGENT,
            CURLOPT_HTTPHEADER => $formattedHeaders,
        ];

        if ($method === 'POST') {
            $options[CURLOPT_POST] = true;
            $options[CURLOPT_POSTFIELDS] = $body ?? '';
        }

        curl_setopt_array($handle, $options);

        $response = curl_exec($handle);
        if (!is_string($response)) {
            $error = curl_error($handle);
            $errno = curl_errno($handle);
            throw new RuntimeException(sprintf('HTTPS %s request to %s failed (cURL #%d): %s', $method, $url, $errno, $error));
        }

        $statusCode = (int) curl_getinfo($handle, CURLINFO_RESPONSE_CODE);
        if ($statusCode < 200 || $statusCode >= 300) {
            throw new RuntimeException(sprintf('HTTPS %s request to %s returned HTTP %d.', $method, $url, $statusCode));
        }

        return $response;
    }
}
