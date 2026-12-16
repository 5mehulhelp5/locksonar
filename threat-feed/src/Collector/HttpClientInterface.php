<?php

declare(strict_types=1);

namespace Kadvora\LockSonar\ThreatFeed\Collector;

interface HttpClientInterface
{
    /**
     * Performs an HTTPS GET request and returns the raw response body.
     *
     * @param array<string, string> $headers
     */
    public function get(string $url, array $headers = []): string;

    /**
     * Performs an HTTPS POST request with a JSON body and returns the raw response body.
     *
     * @param array<string, mixed> $payload
     * @param array<string, string> $headers
     */
    public function postJson(string $url, array $payload, array $headers = []): string;
}
