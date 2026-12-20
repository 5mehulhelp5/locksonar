<?php

declare(strict_types=1);

namespace Kadvora\LockSonar\ThreatFeed\Guard;

final class RegressionGuard
{
    /**
     * Validates that a candidate feed does not regress relative to a previously published feed.
     *
     * @param array<mixed> $previousFeed
     * @param array<mixed> $candidateFeed
     * @throws RegressionException
     */
    public function assertNoRegression(
        array $previousFeed,
        array $candidateFeed,
        bool $requireStrictSequenceIncrease = false
    ): void {
        $violations = $this->check($previousFeed, $candidateFeed, $requireStrictSequenceIncrease);
        if ($violations !== []) {
            throw new RegressionException($violations);
        }
    }

    /**
     * Returns a list of anti-regression violations between previous and candidate feeds.
     *
     * @param array<mixed> $previousFeed
     * @param array<mixed> $candidateFeed
     * @return list<string>
     */
    public function check(
        array $previousFeed,
        array $candidateFeed,
        bool $requireStrictSequenceIncrease = false
    ): array {
        $violations = [];

        $prevSeq = is_int($previousFeed['sequence_number'] ?? null) ? $previousFeed['sequence_number'] : 0;
        $candSeq = is_int($candidateFeed['sequence_number'] ?? null) ? $candidateFeed['sequence_number'] : 0;

        if ($requireStrictSequenceIncrease && ($prevSeq < 1 || $candSeq < 1)) {
            $violations[] = 'Previous and candidate sequence_number must be positive integers for publication.';
        } elseif ($candSeq < $prevSeq) {
            $violations[] = sprintf(
                'sequence_number regressed from %d to %d (rollback forbidden).',
                $prevSeq,
                $candSeq
            );
        } elseif ($requireStrictSequenceIncrease && $candSeq <= $prevSeq) {
            $violations[] = sprintf(
                'sequence_number must strictly increase (previous: %d, candidate: %d).',
                $prevSeq,
                $candSeq
            );
        }

        $prevCoreIds = $this->extractIds($previousFeed['advisories'] ?? []);
        $candCoreIds = $this->extractIds($candidateFeed['advisories'] ?? []);

        $prevThirdPartyIds = $this->extractIds($previousFeed['third_party_advisories'] ?? []);
        $candThirdPartyIds = $this->extractIds($candidateFeed['third_party_advisories'] ?? []);

        foreach ($prevCoreIds as $id => $_) {
            if (!isset($candCoreIds[$id])) {
                $violations[] = sprintf('Core advisory "%s" disappeared from candidate feed.', $id);
            }
        }

        foreach ($prevThirdPartyIds as $id => $_) {
            if (!isset($candThirdPartyIds[$id])) {
                $violations[] = sprintf('Third-party advisory "%s" disappeared from candidate feed.', $id);
            }
        }

        $prevCoreCount = count($prevCoreIds);
        $candCoreCount = count($candCoreIds);
        if ($candCoreCount < $prevCoreCount) {
            $violations[] = sprintf(
                'Core advisory count dropped from %d to %d.',
                $prevCoreCount,
                $candCoreCount
            );
        }

        $prevThirdPartyCount = count($prevThirdPartyIds);
        $candThirdPartyCount = count($candThirdPartyIds);
        if ($candThirdPartyCount < $prevThirdPartyCount) {
            $violations[] = sprintf(
                'Third-party advisory count dropped from %d to %d.',
                $prevThirdPartyCount,
                $candThirdPartyCount
            );
        }

        $prevTotal = $prevCoreCount + $prevThirdPartyCount;
        $candTotal = $candCoreCount + $candThirdPartyCount;
        if ($candTotal < $prevTotal) {
            $violations[] = sprintf(
                'Total advisory count dropped from %d to %d.',
                $prevTotal,
                $candTotal
            );
        }

        return $violations;
    }

    /**
     * @return array<string, bool>
     */
    private function extractIds(mixed $items): array
    {
        if (!is_array($items)) {
            return [];
        }

        $ids = [];
        foreach ($items as $item) {
            if (is_array($item) && is_string($item['id'] ?? null) && $item['id'] !== '') {
                $ids[$item['id']] = true;
            }
        }

        return $ids;
    }
}
