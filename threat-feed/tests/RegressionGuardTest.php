<?php

declare(strict_types=1);

namespace Kadvora\LockSonar\ThreatFeed\Tests;

use Kadvora\LockSonar\ThreatFeed\Guard\RegressionException;
use Kadvora\LockSonar\ThreatFeed\Guard\RegressionGuard;
use PHPUnit\Framework\TestCase;

final class RegressionGuardTest extends TestCase
{
    public function testAllowsMonotonicIncreaseWithRetainedAndAddedAdvisories(): void
    {
        $previous = [
            'sequence_number' => 2026121601,
            'advisories' => [
                ['id' => 'LSN-2026-0120'],
                ['id' => 'LSN-2026-0146'],
            ],
            'third_party_advisories' => [
                ['id' => 'LSN-3P-2026-0042'],
            ],
        ];

        $candidate = [
            'sequence_number' => 2026121602,
            'advisories' => [
                ['id' => 'LSN-2026-0120'],
                ['id' => 'LSN-2026-0146'],
                ['id' => 'LSN-2026-0153'],
            ],
            'third_party_advisories' => [
                ['id' => 'LSN-3P-2026-0042'],
                ['id' => 'LSN-3P-2026-0058'],
            ],
        ];

        $guard = new RegressionGuard();
        self::assertSame([], $guard->check($previous, $candidate));
        $guard->assertNoRegression($previous, $candidate, requireStrictSequenceIncrease: true);
    }

    public function testEqualSequenceIsAllowedForOfflineRebuildButBlockedForPublication(): void
    {
        $feed = ['sequence_number' => 42];
        $guard = new RegressionGuard();
        $guard->assertNoRegression($feed, $feed);

        $this->expectException(RegressionException::class);
        $this->expectExceptionMessage('sequence_number must strictly increase');
        $guard->assertNoRegression($feed, $feed, requireStrictSequenceIncrease: true);
    }

    public function testPublicationRequiresValidPreviousSequence(): void
    {
        $this->expectException(RegressionException::class);
        $this->expectExceptionMessage('must be positive integers');
        (new RegressionGuard())->assertNoRegression(
            ['sequence_number' => '42'],
            ['sequence_number' => 43],
            requireStrictSequenceIncrease: true
        );
    }

    public function testBlocksWhenSequenceNumberDecreases(): void
    {
        $previous = [
            'sequence_number' => 2026121605,
            'advisories' => [['id' => 'LSN-2026-0146']],
            'third_party_advisories' => [['id' => 'LSN-3P-2026-0042']],
        ];

        $candidate = [
            'sequence_number' => 2026121604,
            'advisories' => [['id' => 'LSN-2026-0146']],
            'third_party_advisories' => [['id' => 'LSN-3P-2026-0042']],
        ];

        $guard = new RegressionGuard();

        $this->expectException(RegressionException::class);
        $this->expectExceptionMessage('sequence_number regressed');
        $guard->assertNoRegression($previous, $candidate, requireStrictSequenceIncrease: true);
    }

    public function testBlocksWhenCoreAdvisoryDisappears(): void
    {
        $previous = [
            'sequence_number' => 2026121602,
            'advisories' => [
                ['id' => 'LSN-2026-0120'],
                ['id' => 'LSN-2026-0146'],
            ],
            'third_party_advisories' => [
                ['id' => 'LSN-3P-2026-0042'],
            ],
        ];

        $candidate = [
            'sequence_number' => 2026121603,
            'advisories' => [
                ['id' => 'LSN-2026-0120'],
            ],
            'third_party_advisories' => [
                ['id' => 'LSN-3P-2026-0042'],
            ],
        ];

        $guard = new RegressionGuard();

        try {
            $guard->assertNoRegression($previous, $candidate);
            self::fail('Expected RegressionException when a core advisory disappears.');
        } catch (RegressionException $exception) {
            $joined = implode("\n", $exception->getViolations());
            self::assertStringContainsString('LSN-2026-0146', $joined);
            self::assertStringContainsString('Core advisory count dropped', $joined);
        }
    }

    public function testBlocksWhenThirdPartyAdvisoryDisappearsEvenIfReplaced(): void
    {
        $previous = [
            'sequence_number' => 2026121602,
            'advisories' => [
                ['id' => 'LSN-2026-0120'],
            ],
            'third_party_advisories' => [
                ['id' => 'LSN-3P-2026-0042'],
            ],
        ];

        $candidate = [
            'sequence_number' => 2026121603,
            'advisories' => [
                ['id' => 'LSN-2026-0120'],
            ],
            'third_party_advisories' => [
                ['id' => 'LSN-3P-2026-9999'],
            ],
        ];

        $guard = new RegressionGuard();

        $this->expectException(RegressionException::class);
        $this->expectExceptionMessage('LSN-3P-2026-0042');
        $guard->assertNoRegression($previous, $candidate);
    }
}
