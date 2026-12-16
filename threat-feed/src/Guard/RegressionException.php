<?php

declare(strict_types=1);

namespace Kadvora\LockSonar\ThreatFeed\Guard;

use RuntimeException;

final class RegressionException extends RuntimeException
{
    /** @var list<string> */
    private array $violations;

    /**
     * @param list<string> $violations
     */
    public function __construct(array $violations)
    {
        $this->violations = $violations;
        parent::__construct('Feed regression detected: ' . implode('; ', $violations));
    }

    /**
     * @return list<string>
     */
    public function getViolations(): array
    {
        return $this->violations;
    }
}
