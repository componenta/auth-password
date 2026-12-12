<?php

declare(strict_types=1);

namespace Componenta\Auth\Password\Tests;

use Componenta\Auth\Password\PasswordReset\ForgotPasswordHandler;
use Componenta\Auth\Token\TokenRequest;
use Componenta\Auth\Token\TokenRequestQueueInterface;
use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseFactoryInterface;

final class ForgotPasswordHandlerTest extends TestCase
{
    /** @return iterable<string, array{mixed}> */
    public static function invalidIdentityValues(): iterable
    {
        yield 'missing' => [null];
        yield 'not a string' => [42];
        yield 'empty' => [''];
        yield 'too long' => [str_repeat('a', 321)];
        yield 'surrounding spaces' => [' user@example.test'];
        yield 'embedded control byte' => ["user\0@example.test"];
    }

    #[DataProvider('invalidIdentityValues')]
    public function testInvalidIdentityDoesNotEnqueueDelivery(mixed $identity): void
    {
        $queue = $this->createMock(TokenRequestQueueInterface::class);
        $queue->expects(self::never())->method('enqueue');
        $request = (new ServerRequest('POST', '/forgot-password'))->withParsedBody(['email' => $identity]);

        $response = (new ForgotPasswordHandler($queue, new Psr17Factory()))->handle($request);

        self::assertSame(400, $response->getStatusCode());
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        self::assertSame('application/json', $response->getHeaderLine('Content-Type'));
        self::assertSame('no-cache', $response->getHeaderLine('Pragma'));
        self::assertSame(
            ['error' => 'invalid_email'],
            json_decode((string) $response->getBody(), true, flags: JSON_THROW_ON_ERROR),
        );
    }

    public function testResponseFactoryFailureIsNotTreatedAsAnInvalidEmail(): void
    {
        $queue = $this->createMock(TokenRequestQueueInterface::class);
        $queue->expects(self::never())->method('enqueue');
        $failure = new \InvalidArgumentException('Cannot create the response.');
        $responses = $this->createMock(ResponseFactoryInterface::class);
        $responses->expects(self::once())->method('createResponse')->with(200)->willThrowException($failure);
        $request = (new ServerRequest('POST', '/forgot-password'))->withParsedBody(['email' => 'user@example.test']);

        $this->expectExceptionObject($failure);

        (new ForgotPasswordHandler($queue, $responses))->handle($request);
    }

    public function testQueuesTheUnchangedIdentityAndPasswordResetPurpose(): void
    {
        $identity = 'User@Example.Test';
        $queue = $this->createMock(TokenRequestQueueInterface::class);
        $queue->expects(self::once())->method('enqueue')->with(self::callback(
            static fn (TokenRequest $work): bool => $work->identity === $identity
                && $work->purpose->value === 'password_reset'
                && $work->binding === null
                && $work->context === [],
        ));

        $response = (new ForgotPasswordHandler($queue, new Psr17Factory()))->handle(
            (new ServerRequest('POST', '/forgot-password'))->withParsedBody(['email' => $identity]),
        );

        self::assertSame(200, $response->getStatusCode());
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        self::assertSame('application/json', $response->getHeaderLine('Content-Type'));
        self::assertSame('no-cache', $response->getHeaderLine('Pragma'));
    }
}
