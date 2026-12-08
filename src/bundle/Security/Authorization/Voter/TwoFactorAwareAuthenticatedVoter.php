<?php

declare(strict_types=1);

namespace Scheb\TwoFactorBundle\Security\Authorization\Voter;

use Scheb\TwoFactorBundle\Security\Authentication\Token\TwoFactorTokenInterface;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Authorization\Voter\AuthenticatedVoter;
use Symfony\Component\Security\Core\Authorization\Voter\CacheableVoterInterface;
use Symfony\Component\Security\Core\Authorization\Voter\Vote;
use Symfony\Component\Security\Core\Authorization\Voter\VoterInterface;
use function count;
use function in_array;

/**
 * Decorates Symfony's AuthenticatedVoter, to make sure a user in the "2fa in progress" phase is not granted
 * IS_AUTHENTICATED. The trust resolver has to keep considering such a token "authenticated", otherwise it would not be
 * persisted in the session, so the attribute is denied on the voter level.
 *
 * @final
 */
class TwoFactorAwareAuthenticatedVoter implements CacheableVoterInterface
{
    public function __construct(private readonly VoterInterface $decoratedVoter)
    {
    }

    /**
     * {@inheritDoc}
     */
    public function vote(TokenInterface $token, mixed $subject, array $attributes, Vote|null $vote = null): int
    {
        if (!$token instanceof TwoFactorTokenInterface || !in_array(AuthenticatedVoter::IS_AUTHENTICATED, $attributes, true)) {
            return $this->delegateVote($token, $subject, $attributes, $vote);
        }

        $otherAttributes = [];
        /** @psalm-suppress MixedAssignment */
        foreach ($attributes as $attribute) {
            if (AuthenticatedVoter::IS_AUTHENTICATED === $attribute) {
                continue;
            }

            $otherAttributes[] = $attribute;
        }

        if (0 === count($otherAttributes)) {
            $vote?->addReason('Two-factor authentication is in progress.');

            return VoterInterface::ACCESS_DENIED;
        }

        $result = $this->delegateVote($token, $subject, $otherAttributes, $vote);
        if (VoterInterface::ACCESS_ABSTAIN === $result) {
            // IS_AUTHENTICATED is a supported attribute and it was not granted, so the voter must not abstain
            $vote?->addReason('Two-factor authentication is in progress.');

            return VoterInterface::ACCESS_DENIED;
        }

        return $result;
    }

    public function supportsAttribute(string $attribute): bool
    {
        return !$this->decoratedVoter instanceof CacheableVoterInterface || $this->decoratedVoter->supportsAttribute($attribute);
    }

    public function supportsType(string $subjectType): bool
    {
        return !$this->decoratedVoter instanceof CacheableVoterInterface || $this->decoratedVoter->supportsType($subjectType);
    }

    /**
     * @param array<mixed> $attributes
     *
     * @return VoterInterface::ACCESS_*
     */
    private function delegateVote(TokenInterface $token, mixed $subject, array $attributes, Vote|null $vote): int
    {
        if (null === $vote) {
            return $this->decoratedVoter->vote($token, $subject, $attributes);
        }

        /** @psalm-suppress TooManyArguments */
        return $this->decoratedVoter->vote($token, $subject, $attributes, $vote);
    }
}
