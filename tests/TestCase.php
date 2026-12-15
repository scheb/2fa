<?php

declare(strict_types=1);

namespace Scheb\TwoFactorBundle\Tests;

use PHPUnit\Framework\TestCase as PHPUnitTestCase;
use SensitiveParameter;
use Throwable;
use function ini_get;
use function sprintf;

// phpcs:ignore Symfony.NamingConventions.ValidClassName
abstract class TestCase extends PHPUnitTestCase
{
    /**
     * Assert that the exception thrown by the call does not have the value (a code, a secret) as an argument in its
     * stack trace, from where it would end up in the logs.
     */
    protected function assertNotInStackTraceOfException(
        #[SensitiveParameter]
        string $sensitiveValue,
        callable $throwingCall,
    ): void {
        if (ini_get('zend.exception_ignore_args')) {
            $this->markTestSkipped('Stack traces have no arguments with zend.exception_ignore_args');
        }

        try {
            $throwingCall();
        } catch (Throwable $exception) {
            foreach ($exception->getTrace() as $frame) {
                $this->assertNotContains(
                    $sensitiveValue,
                    $frame['args'] ?? [],
                    sprintf('The stack trace has the value as an argument of %s()', $frame['function']),
                );
            }

            return;
        }

        $this->fail('The call was expected to throw an exception');
    }
}
