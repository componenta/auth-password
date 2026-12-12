<?php

declare(strict_types=1);

namespace Componenta\Auth\Password\Tests;

use Componenta\Auth\Password\PasswordReset\PasswordResetResult;
use Componenta\Auth\Password\PasswordReset\PasswordResetServiceInterface;
use Componenta\Auth\Password\PasswordReset\ResetPasswordHandler;
use Componenta\Auth\Token\TokenCredential;
use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\Response;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseFactoryInterface;

final class PasswordResetHandlerTest extends TestCase
{
    public function testDelegatesValidatedCredentialToApplicationResetService(): void
    {
        $credential = TokenCredential::fromBytes(str_repeat('a', 32));
        $service = $this->createMock(PasswordResetServiceInterface::class);
        $service->expects(self::once())
            ->method('reset')
            ->with(
                self::callback(
                    static fn(TokenCredential $value): bool =>
                        $value->toString() === $credential->toString(),
                ),
                'new-password',
            )
            ->willReturn(PasswordResetResult::Success);
        $responses = $this->createStub(ResponseFactoryInterface::class);
        $responses->method('createResponse')->willReturnCallback(
            static fn(int $status): Response => new Response($status),
        );
        $request = (new ServerRequest('POST', '/reset'))
            ->withParsedBody([
                'token' => $credential->toString(),
                'password' => 'new-password',
                'passwordConfirmation' => 'new-password',
            ]);

        $response = (new ResetPasswordHandler($service, $responses))
            ->handle($request);

        self::assertSame(200, $response->getStatusCode());
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        self::assertSame('application/json', $response->getHeaderLine('Content-Type'));
        self::assertSame('no-cache', $response->getHeaderLine('Pragma'));
    }

    public function testInvalidResetInputDoesNotInvokeTheResetService(): void
    {
        $service = $this->createMock(PasswordResetServiceInterface::class);
        $service->expects(self::never())->method('reset');
        $request = (new ServerRequest('POST', '/reset'))->withParsedBody([
            'token' => 'invalid-credential',
            'password' => str_repeat('x', 4097),
            'passwordConfirmation' => 'different',
        ]);

        $response = (new ResetPasswordHandler($service, new Psr17Factory()))->handle($request);

        self::assertSame(422, $response->getStatusCode());
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        self::assertSame('application/json', $response->getHeaderLine('Content-Type'));
        self::assertSame('no-cache', $response->getHeaderLine('Pragma'));
        self::assertSame(
            ['errors' => [
                'token' => ['Token is invalid.'],
                'password' => ['Password is invalid.'],
                'passwordConfirmation' => ['Passwords do not match.'],
            ]],
            json_decode((string) $response->getBody(), true, flags: JSON_THROW_ON_ERROR),
        );
    }

    /** @return iterable<string, array{PasswordResetResult, int, array<string, mixed>}> */
    public static function declinedResets(): iterable
    {
        yield 'invalid token' => [PasswordResetResult::InvalidToken, 400, ['error' => 'invalid_token']];
        yield 'rejected password' => [
            PasswordResetResult::PasswordRejected, 422,
            ['errors' => ['password' => ['Password does not satisfy policy.']]],
        ];
    }

    /** @param array<string, mixed> $payload */
    #[DataProvider('declinedResets')]
    public function testMapsServiceDenialsWithoutPublishingSuccess(
        PasswordResetResult $result,
        int $status,
        array $payload,
    ): void {
        $service = $this->createMock(PasswordResetServiceInterface::class);
        $service->expects(self::once())->method('reset')->willReturn($result);
        $request = (new ServerRequest('POST', '/reset'))->withParsedBody([
            'token' => TokenCredential::fromBytes(str_repeat('a', 32))->toString(),
            'password' => 'new-password',
            'passwordConfirmation' => 'new-password',
        ]);

        $response = (new ResetPasswordHandler($service, new Psr17Factory()))->handle($request);

        self::assertSame($status, $response->getStatusCode());
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        self::assertSame('application/json', $response->getHeaderLine('Content-Type'));
        self::assertSame('no-cache', $response->getHeaderLine('Pragma'));
        self::assertSame($payload, json_decode((string) $response->getBody(), true, flags: JSON_THROW_ON_ERROR));
    }
}
