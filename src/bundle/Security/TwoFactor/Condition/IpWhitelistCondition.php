<?php

declare(strict_types=1);

namespace Scheb\TwoFactorBundle\Security\TwoFactor\Condition;

use Scheb\TwoFactorBundle\Security\TwoFactor\AuthenticationContextInterface;
use Scheb\TwoFactorBundle\Security\TwoFactor\IpWhitelist\IpWhitelistProviderInterface;
use Symfony\Component\HttpFoundation\IpUtils;
use function array_diff;
use function filter_var;
use function inet_ntop;
use function inet_pton;
use function str_starts_with;
use function substr;
use const FILTER_FLAG_IPV6;
use const FILTER_VALIDATE_IP;

/**
 * @final
 */
class IpWhitelistCondition implements TwoFactorConditionInterface
{
    /**
     * IPv6 subnets that embed an IPv4 address. Every host of the IPv4 internet has an address in each of them, so such a
     * subnet as a whole says nothing about where a client is located. IpUtils::PRIVATE_SUBNETS contains them, because
     * it is a deny list for outgoing requests. They are never whitelisted as a whole, subnets within them still can be.
     */
    private const array IPV4_EMBEDDING_SUBNETS = [
        '::ffff:0:0/96', // IPv4-mapped IPv6 addresses (RFC 4291 section 2.5.5.2)
        '::/96', // IPv4-compatible IPv6 addresses (RFC 4291 section 2.5.5.1)
        '2002::/16', // 6to4 (RFC 3056)
        '2001::/32', // Teredo tunneling (RFC 4380)
        '64:ff9b::/96', // NAT64 well-known prefix (RFC 6052)
        '64:ff9b:1::/48', // NAT64 local-use prefix (RFC 8215)
    ];

    private const string IPV4_MAPPED_PREFIX = "\0\0\0\0\0\0\0\0\0\0\xFF\xFF";

    public function __construct(private readonly IpWhitelistProviderInterface $ipWhitelistProvider)
    {
    }

    public function shouldPerformTwoFactorAuthentication(AuthenticationContextInterface $context): bool
    {
        $request = $context->getRequest();
        $requestIp = $request->getClientIp();
        if (null === $requestIp) {
            return true;
        }

        $whitelistedIps = array_diff($this->ipWhitelistProvider->getWhitelistedIps($context), self::IPV4_EMBEDDING_SUBNETS);
        if (IpUtils::checkIp($requestIp, $whitelistedIps)) {
            return false;
        }

        // An IPv4 client of a dual-stack socket has an IPv4-mapped IPv6 address, it is whitelisted as that IPv4 client
        $mappedIpv4 = $this->getMappedIpv4($requestIp);

        return null === $mappedIpv4 || !IpUtils::checkIp($mappedIpv4, $whitelistedIps);
    }

    private function getMappedIpv4(string $ip): string|null
    {
        if (false === filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
            return null;
        }

        $packedIp = (string) inet_pton($ip);
        if (!str_starts_with($packedIp, self::IPV4_MAPPED_PREFIX)) {
            return null;
        }

        $ipv4 = inet_ntop(substr($packedIp, 12));

        return false !== $ipv4 ? $ipv4 : null;
    }
}
