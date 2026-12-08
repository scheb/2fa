<?php

declare(strict_types=1);

namespace Scheb\TwoFactorBundle\Tests\Security\Authorization\Voter;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\MockObject\MockObject;
use Scheb\TwoFactorBundle\Security\Authentication\Token\TwoFactorTokenInterface;
use Scheb\TwoFactorBundle\Security\Authorization\Voter\TwoFactorAwareAuthenticatedVoter;
use Scheb\TwoFactorBundle\Tests\TestCase;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Authorization\Voter\AuthenticatedVoter;
use Symfony\Component\Security\Core\Authorization\Voter\CacheableVoterInterface;
use Symfony\Component\Security\Core\Authorization\Voter\Vote;
use Symfony\Component\Security\Core\Authorization\Voter\VoterInterface;
use function class_exists;

class TwoFactorAwareAuthenticatedVoterTest extends TestCase
{
    private MockObject&VoterInterface $decoratedVoter;
    private TwoFactorAwareAuthenticatedVoter $voter;

    protected function setUp(): void
    {
        $this->decoratedVoter = $this->createMock(VoterInterface::class);
        $this->voter = new TwoFactorAwareAuthenticatedVoter($this->decoratedVoter);
    }

    #[Test]
    public function vote_isNotTwoFactorToken_returnResultFromDecoratedVoter(): void
    {
        $token = $this->createStub(TokenInterface::class);
        $vote = class_exists(Vote::class) ? new Vote() : null;

        $expectedArgs = null !== $vote
            ? [$token, null, [AuthenticatedVoter::IS_AUTHENTICATED], $vote]
            : [$token, null, [AuthenticatedVoter::IS_AUTHENTICATED]];

        $this->decoratedVoter
            ->expects($this->once())
            ->method('vote')
            ->with(...$expectedArgs)
            ->willReturn(VoterInterface::ACCESS_GRANTED);

        $returnValue = $this->voter->vote($token, null, [AuthenticatedVoter::IS_AUTHENTICATED], $vote);
        $this->assertEquals(VoterInterface::ACCESS_GRANTED, $returnValue);
    }

    #[Test]
    public function vote_isTwoFactorTokenWithoutIsAuthenticated_returnResultFromDecoratedVoter(): void
    {
        $token = $this->createStub(TwoFactorTokenInterface::class);
        $vote = class_exists(Vote::class) ? new Vote() : null;

        $expectedArgs = null !== $vote
            ? [$token, null, [AuthenticatedVoter::IS_AUTHENTICATED_FULLY], $vote]
            : [$token, null, [AuthenticatedVoter::IS_AUTHENTICATED_FULLY]];

        $this->decoratedVoter
            ->expects($this->once())
            ->method('vote')
            ->with(...$expectedArgs)
            ->willReturn(VoterInterface::ACCESS_DENIED);

        $returnValue = $this->voter->vote($token, null, [AuthenticatedVoter::IS_AUTHENTICATED_FULLY], $vote);
        $this->assertEquals(VoterInterface::ACCESS_DENIED, $returnValue);
    }

    #[Test]
    public function vote_isTwoFactorTokenWithIsAuthenticatedOnly_returnDeniedWithoutAskingDecoratedVoter(): void
    {
        $token = $this->createStub(TwoFactorTokenInterface::class);
        $vote = class_exists(Vote::class) ? new Vote() : null;

        $this->decoratedVoter
            ->expects($this->never())
            ->method('vote');

        $returnValue = $this->voter->vote($token, null, [AuthenticatedVoter::IS_AUTHENTICATED], $vote);
        $this->assertEquals(VoterInterface::ACCESS_DENIED, $returnValue);
        if (null === $vote) {
            return;
        }

        $this->assertSame(['Two-factor authentication is in progress.'], $vote->reasons);
    }

    #[Test]
    #[DataProvider('provideDecoratedResultAndExpectedResult')]
    public function vote_isTwoFactorTokenWithIsAuthenticatedAndOthers_askDecoratedVoterForOthersOnly(int $decoratedResult, int $expectedResult, bool $expectReason): void
    {
        $token = $this->createStub(TwoFactorTokenInterface::class);
        $vote = class_exists(Vote::class) ? new Vote() : null;

        $expectedArgs = null !== $vote
            ? [$token, null, [AuthenticatedVoter::IS_IMPERSONATOR], $vote]
            : [$token, null, [AuthenticatedVoter::IS_IMPERSONATOR]];

        $this->decoratedVoter
            ->expects($this->once())
            ->method('vote')
            ->with(...$expectedArgs)
            ->willReturn($decoratedResult);

        $returnValue = $this->voter->vote($token, null, [AuthenticatedVoter::IS_AUTHENTICATED, AuthenticatedVoter::IS_IMPERSONATOR], $vote);
        $this->assertEquals($expectedResult, $returnValue);

        if (null === $vote) {
            return;
        }

        if ($expectReason) {
            $this->assertSame(['Two-factor authentication is in progress.'], $vote->reasons);
        } else {
            $this->assertSame([], $vote->reasons);
        }
    }

    /**
     * @return array<array{int, int, bool}>
     */
    public static function provideDecoratedResultAndExpectedResult(): array
    {
        return [
            [VoterInterface::ACCESS_GRANTED, VoterInterface::ACCESS_GRANTED, false],
            [VoterInterface::ACCESS_DENIED, VoterInterface::ACCESS_DENIED, false],
            // IS_AUTHENTICATED was not granted, so it must not be an abstain
            [VoterInterface::ACCESS_ABSTAIN, VoterInterface::ACCESS_DENIED, true],
        ];
    }

    #[Test]
    public function supportsAttribute_nonCacheableDecoratedVoter_returnTrue(): void
    {
        $voter = new TwoFactorAwareAuthenticatedVoter($this->createStub(VoterInterface::class));
        $this->assertTrue($voter->supportsAttribute(AuthenticatedVoter::IS_AUTHENTICATED));
        $this->assertTrue($voter->supportsAttribute('ANY_ATTRIBUTE'));
    }

    #[Test]
    #[DataProvider('provideBooleanResults')]
    public function supportsAttribute_cacheableDecoratedVoter_returnResultFromDecoratedVoter(bool $decoratedResult): void
    {
        $decoratedVoter = $this->createMock(CacheableVoterInterface::class);
        $decoratedVoter
            ->expects($this->once())
            ->method('supportsAttribute')
            ->with(AuthenticatedVoter::IS_AUTHENTICATED)
            ->willReturn($decoratedResult);

        $voter = new TwoFactorAwareAuthenticatedVoter($decoratedVoter);
        $this->assertSame($decoratedResult, $voter->supportsAttribute(AuthenticatedVoter::IS_AUTHENTICATED));
    }

    #[Test]
    public function supportsType_nonCacheableDecoratedVoter_returnTrue(): void
    {
        $voter = new TwoFactorAwareAuthenticatedVoter($this->createStub(VoterInterface::class));
        $this->assertTrue($voter->supportsType('string'));
    }

    #[Test]
    #[DataProvider('provideBooleanResults')]
    public function supportsType_cacheableDecoratedVoter_returnResultFromDecoratedVoter(bool $decoratedResult): void
    {
        $decoratedVoter = $this->createMock(CacheableVoterInterface::class);
        $decoratedVoter
            ->expects($this->once())
            ->method('supportsType')
            ->with('string')
            ->willReturn($decoratedResult);

        $voter = new TwoFactorAwareAuthenticatedVoter($decoratedVoter);
        $this->assertSame($decoratedResult, $voter->supportsType('string'));
    }

    /**
     * @return array<array<bool>>
     */
    public static function provideBooleanResults(): array
    {
        return [
            [true],
            [false],
        ];
    }
}
