<?php

declare(strict_types=1);

namespace Componenta\Auth\Password\Tests;

use Componenta\Auth\Context;
use Componenta\Auth\Denied\InvalidCredentials;
use Componenta\Auth\Password\PasswordHashAwareInterface;
use Componenta\Auth\Password\PasswordIdentityProviderInterface;
use Componenta\Auth\Password\PasswordPayload;
use Componenta\Auth\Password\PasswordStrategy;
use Componenta\Identity\IdentityInterface;
use Componenta\Identity\Uuid;
use Componenta\Identity\UuidInterface;
use Componenta\Stdlib\PasswordHasher;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class PasswordHasherIntegrationTest extends TestCase
{
    /** @return iterable<string, array{string, bool}> */
    public static function bcryptPasswords(): iterable
    {
        yield 'complete 72-byte password' => [str_repeat('a', 72), true];
        yield 'incorrect password' => [str_repeat('b', 72), false];
        yield 'matching prefix with extra byte' => [str_repeat('a', 73), false];
        yield 'matching prefix with NUL byte' => [str_repeat('a', 72) . "\0", false];
    }

    #[DataProvider('bcryptPasswords')]
    public function testBcryptAuthenticationRequiresTheCompletePassword(
        string $password,
        bool $accepted,
    ): void {
        $hasher = new PasswordHasher(options: ['cost' => 4]);
        $identity = self::identity($hasher->hash(str_repeat('a', 72))->value);
        $strategy = new PasswordStrategy(
            self::provider($identity),
            $hasher,
            $identity->passwordHash,
        );

        $result = $strategy->attempt(
            new PasswordPayload('user@example.com', $password),
            new Context(),
        );

        if ($accepted) {
            self::assertSame($identity, $result->subject);
            self::assertSame(['password'], $result->evidence?->methods);
        } else {
            self::assertInstanceOf(InvalidCredentials::class, $result->subject);
            self::assertNull($result->evidence);
        }
    }

    public function testArgonPasswordIsVerifiedUsingItsStoredAlgorithm(): void
    {
        if (!in_array('argon2id', password_algos(), true)) {
            self::markTestSkipped('Argon2id is required.');
        }

        $password = str_repeat('long-password-', 8);
        $identity = self::identity(password_hash(
            $password,
            PASSWORD_ARGON2ID,
            ['memory_cost' => 1024, 'time_cost' => 1],
        ));
        $strategy = new PasswordStrategy(
            self::provider($identity),
            new PasswordHasher(options: ['cost' => 4]),
            $identity->passwordHash,
        );

        $result = $strategy->attempt(
            new PasswordPayload('user@example.com', $password),
            new Context(),
        );

        self::assertSame($identity, $result->subject);
        self::assertSame(['knowledge'], $result->evidence?->capabilities);
    }

    private static function identity(
        string $hash,
    ): IdentityInterface&PasswordHashAwareInterface {
        return new class($hash) implements IdentityInterface, PasswordHashAwareInterface {
            public UuidInterface $uuid;

            public function __construct(public string $passwordHash)
            {
                $this->uuid = Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abc');
            }
        };
    }

    private static function provider(
        IdentityInterface&PasswordHashAwareInterface $identity,
    ): PasswordIdentityProviderInterface {
        return new class($identity) implements PasswordIdentityProviderInterface {
            public function __construct(
                private readonly IdentityInterface&PasswordHashAwareInterface $identity,
            ) {}

            public function findByIdentity(
                string $identity,
            ): null|(IdentityInterface&PasswordHashAwareInterface) {
                return $identity === 'user@example.com' ? $this->identity : null;
            }
        };
    }
}
