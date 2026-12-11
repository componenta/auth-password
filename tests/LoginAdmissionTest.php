<?php

declare(strict_types=1);

namespace Componenta\Auth\Password\Tests;

use Componenta\Auth\AuthenticationAdmission;
use Componenta\Auth\AuthenticationEvidence;
use Componenta\Auth\AuthenticationGuardInterface;
use Componenta\Auth\AuthenticationResult;
use Componenta\Auth\AuthenticatorInterface;
use Componenta\Auth\Denied\DeniedReason;
use Componenta\Auth\Http\CredentialTransportState;
use Componenta\Auth\Http\DeniedResponseFactoryInterface;
use Componenta\Auth\Http\PayloadStorageInterface;
use Componenta\Auth\Session\AuthenticatedSessionIssuer;
use Componenta\Auth\Session\AuthSessionManagerInterface;
use Componenta\Auth\Session\AuthSessionPolicyProviderInterface;
use Componenta\Auth\Session\PreAuthenticationCredential;
use Componenta\Auth\Session\PreAuthenticationManagerInterface;
use Componenta\Auth\Session\PreAuthenticationRequestToken;
use Componenta\Auth\Session\PreAuthenticationTransaction;
use Componenta\Auth\Session\Http\AuthSessionGrantPublisher;
use Componenta\Auth\Session\Http\PreAuthenticationConsumer;
use Componenta\Auth\Session\Http\PreAuthenticationCookieTransport;
use Componenta\Auth\Session\Http\PreAuthenticationGrantPublisher;
use Componenta\Auth\Session\Http\SessionMetadataExtractorInterface;
use Componenta\Identity\IdentityInterface;
use Componenta\Identity\IdentityProviderInterface;
use Componenta\Identity\UuidFactory;
use Componenta\Identity\UuidInterface;
use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\Response;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class LoginAdmissionTest extends TestCase
{
    /** @return iterable<string, array{bool}> */
    public static function invalidConsumption(): iterable
    {
        yield 'already consumed' => [false];
        yield 'different browser transaction' => [true];
    }

    #[DataProvider('invalidConsumption')]
    public function testSuccessfulPasswordProofRequiresConsumptionOfTheVerifiedTransaction(bool $different): void
    {
        $uuids = new UuidFactory();
        $identity = new readonly class($uuids->generate()) implements IdentityInterface {
            public function __construct(public UuidInterface $uuid) {}
        };
        $proof = new AuthenticationEvidence(['password'], ['knowledge']);
        $authenticator = $this->createMock(AuthenticatorInterface::class);
        $authenticator->expects(self::once())->method('attempt')->willReturn(new AuthenticationResult($identity, evidence: $proof));
        $provider = $this->createMock(IdentityProviderInterface::class);
        $provider->expects(self::never())->method('findByUuid');
        $guard = $this->createMock(AuthenticationGuardInterface::class);
        $guard->expects(self::never())->method('check');
        $sessions = $this->createMock(AuthSessionManagerInterface::class);
        $sessions->expects(self::never())->method('create');
        $sessions->expects(self::never())->method('isGrantCurrent');
        $policies = $this->createMock(AuthSessionPolicyProviderInterface::class);
        $policies->expects(self::never())->method('for');
        $storage = $this->createMock(PayloadStorageInterface::class);
        $storage->expects(self::never())->method('store');

        $now = new \DateTimeImmutable('2030-01-01T00:00:00Z');
        $transaction = new PreAuthenticationTransaction($uuids->generate(), $now, $now->modify('+5 minutes'));
        $other = new PreAuthenticationTransaction($uuids->generate(), $now, $now->modify('+5 minutes'));
        $transactions = $this->createMock(PreAuthenticationManagerInterface::class);
        $transactions->expects(self::once())->method('verify')->willReturn($transaction);
        $transactions->expects(self::once())->method('consume')->willReturn($different ? $other : null);
        $metadata = $this->createMock(SessionMetadataExtractorInterface::class);
        $metadata->expects(self::never())->method('extract');
        $denied = $this->createMock(DeniedResponseFactoryInterface::class);
        $denied->expects(self::once())->method('create')
            ->with(self::isInstanceOf(\Componenta\Auth\Denied\InvalidCredentials::class))
            ->willReturn(new Response(401, ['X-Pre-Auth-Token' => 'stale']));
        $cookies = new PreAuthenticationCookieTransport();
        $handler = new \Componenta\Auth\Password\PasswordLoginHandler(
            new \Componenta\Auth\Password\PasswordExtractor(), $authenticator,
            new PreAuthenticationConsumer($transactions, $cookies), new PreAuthenticationGrantPublisher($cookies),
            new AuthenticatedSessionIssuer($sessions, $policies, new AuthenticationAdmission($provider, $guard)),
            new AuthSessionGrantPublisher($sessions, $storage), $metadata, $denied, new Psr17Factory(),
        );
        $request = (new ServerRequest('POST', 'https://example.test/login'))
            ->withCookieParams(['__Host-auth_pre' => PreAuthenticationCredential::generate()->toString()])
            ->withHeader('X-Pre-Auth-Token', PreAuthenticationRequestToken::generate()->toString())
            ->withParsedBody(['email' => 'user@example.test', 'password' => 'example-password']);

        $response = $handler->handle($request);

        self::assertSame(401, $response->getStatusCode());
        self::assertStringContainsString('__Host-auth_pre=;', $response->getHeaderLine('Set-Cookie'));
        self::assertStringContainsString('Max-Age=0', $response->getHeaderLine('Set-Cookie'));
        self::assertFalse($response->hasHeader('X-Pre-Auth-Token'));
        self::assertStringNotContainsString('__Host-auth_session=', $response->getHeaderLine('Set-Cookie'));
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
    }

    /** @return iterable<string, array{bool}> */
    public static function pendingWork(): iterable
    {
        yield 'no pending credential' => [false];
        yield 'reentrant cleanup' => [true];
    }

    #[DataProvider('pendingWork')]
    public function testFinalAdmissionDenialCannotPublishASession(bool $reentrant): void
    {
        $uuids = new UuidFactory();
        $identity = new readonly class($uuids->generate()) implements IdentityInterface {
            public function __construct(public UuidInterface $uuid) {}
        };
        $proof = new AuthenticationEvidence(['password']);
        $authenticator = $this->createStub(AuthenticatorInterface::class);
        $authenticator->method('attempt')->willReturn(new AuthenticationResult($identity, evidence: $proof));
        $provider = $this->createStub(IdentityProviderInterface::class);
        $provider->method('findByUuid')->willReturn($identity);
        $guard = $this->createStub(AuthenticationGuardInterface::class);
        $denial = new DeniedReason('user_disabled');
        $guard->method('check')->willReturn($denial);
        $sessions = $this->createMock(AuthSessionManagerInterface::class);
        $sessions->expects(self::never())->method('create');
        $sessions->expects(self::never())->method('isGrantCurrent');
        $policies = $this->createMock(AuthSessionPolicyProviderInterface::class);
        $policies->expects(self::never())->method('for');
        $storage = $this->createMock(PayloadStorageInterface::class);
        $storage->expects(self::never())->method('store');
        $now = new \DateTimeImmutable('2030-01-01T00:00:00+00:00');
        $transaction = new PreAuthenticationTransaction($uuids->generate(), $now, $now->modify('+5 minutes'));
        $transactions = $this->createStub(PreAuthenticationManagerInterface::class);
        $transactions->method('verify')->willReturn($transaction);
        $transactions->method('consume')->willReturn($transaction);
        $metadata = $this->createStub(SessionMetadataExtractorInterface::class);
        $metadata->method('extract')->willReturn([]);
        $denied = $this->createMock(DeniedResponseFactoryInterface::class);
        $denied->expects(self::once())->method('create')->with($denial)->willReturn(new Response(401));
        $cookies = new PreAuthenticationCookieTransport();
        $handler = new \Componenta\Auth\Password\PasswordLoginHandler(
            new \Componenta\Auth\Password\PasswordExtractor(), $authenticator,
            new PreAuthenticationConsumer($transactions, $cookies), new PreAuthenticationGrantPublisher($cookies),
            new AuthenticatedSessionIssuer($sessions, $policies, new AuthenticationAdmission($provider, $guard)),
            new AuthSessionGrantPublisher($sessions, $storage), $metadata, $denied, new Psr17Factory(),
        );
        $state = new CredentialTransportState();
        $discarded = 0;
        if ($reentrant) {
            $state->queue($storage, new \stdClass());
            $state->onDiscard(static function () use ($state, $storage, &$discarded): void {
                ++$discarded;
                $state->queue($storage, new \stdClass());
                $state->onDiscard(static function () use (&$discarded): void { ++$discarded; });
            });
        }
        $request = (new ServerRequest('POST', 'https://example.test/login'))
            ->withAttribute(CredentialTransportState::class, $state)
            ->withCookieParams(['__Host-auth_pre' => PreAuthenticationCredential::generate()->toString()])
            ->withHeader('X-Pre-Auth-Token', PreAuthenticationRequestToken::generate()->toString())
            ->withParsedBody(['email' => 'user@example.test', 'password' => 'example-password']);
        $response = $state->apply($request, $handler->handle($request));
        self::assertTrue($state->empty);
        self::assertSame($reentrant ? 2 : 0, $discarded);
        self::assertSame(401, $response->getStatusCode());
        self::assertSame('', (string) $response->getBody());
        self::assertStringContainsString('no-store', $response->getHeaderLine('Cache-Control'));
        self::assertStringNotContainsString('__Host-auth_session=', $response->getHeaderLine('Set-Cookie'));
    }
}
