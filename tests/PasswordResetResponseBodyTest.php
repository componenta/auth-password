<?php

declare(strict_types=1);

namespace Componenta\Auth\Password\Tests;

use Componenta\Auth\Password\PasswordReset\ForgotPasswordHandler;
use Componenta\Auth\Password\PasswordReset\PasswordResetResult;
use Componenta\Auth\Password\PasswordReset\PasswordResetServiceInterface;
use Componenta\Auth\Password\PasswordReset\ResetPasswordHandler;
use Componenta\Auth\Token\TokenCredential;
use Componenta\Auth\Token\TokenRequestQueueInterface;
use Nyholm\Psr7\Response;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\StreamInterface;

final class PasswordResetResponseBodyTest extends TestCase
{
    /** @return iterable<string, array{string, string}> */
    public static function publications(): iterable
    {
        foreach (['request', 'reset'] as $operation) {
            foreach (['complete', 'partial', 'stalled', 'throwing', 'not-writable', 'header-failure'] as $mode) {
                yield $operation . '-' . $mode => [$operation, $mode];
            }
        }
    }

    #[DataProvider('publications')]
    public function testCompleteResponseIsPreparedBeforeTheResetTransition(string $operation, string $mode): void
    {
        $sink = new class {
            public string $body = '';
            public int $calls = 0;
        };
        $failure = new \RuntimeException('Synthetic stream failure.');
        $stream = $this->createStub(StreamInterface::class);
        $stream->method('isWritable')->willReturn($mode !== 'not-writable');
        $stream->method('write')->willReturnCallback(static function (string $bytes) use ($sink, $mode, $failure): int {
            if (++$sink->calls > 1) {
                if ($mode === 'stalled') {
                    return 0;
                }
                if ($mode === 'throwing') {
                    throw $failure;
                }
            }

            $written = in_array($mode, ['complete', 'header-failure'], true) ? strlen($bytes) : min(7, strlen($bytes));
            $sink->body .= substr($bytes, 0, $written);

            return $written;
        });
        $stream->method('__toString')->willReturnCallback(static fn(): string => $sink->body);
        $responses = $this->createStub(ResponseFactoryInterface::class);
        if ($mode === 'header-failure') {
            $staged = $this->createStub(ResponseInterface::class);
            $staged->method('getBody')->willReturn($stream);
            $staged->method('withHeader')->willReturnCallback(
                static function (string $name, mixed $value) use ($failure, $staged): ResponseInterface {
                    if ($name === 'Pragma') {
                        throw $failure;
                    }
                    return $staged;
                },
            );
            $responses->method('createResponse')->willReturn($staged);
        } else {
            $responses->method('createResponse')->willReturn(new Response(200, [], $stream));
        }
        $transitions = 0;

        if ($operation === 'request') {
            $queue = $this->createStub(TokenRequestQueueInterface::class);
            $queue->method('enqueue')->willReturnCallback(static function () use (&$transitions): void {
                ++$transitions;
            });
            $handler = new ForgotPasswordHandler($queue, $responses);
            $request = (new ServerRequest('POST', '/forgot-password'))
                ->withParsedBody(['email' => 'user@example.test']);
        } else {
            $service = $this->createStub(PasswordResetServiceInterface::class);
            $service->method('reset')->willReturnCallback(static function () use (&$transitions): PasswordResetResult {
                ++$transitions;

                return PasswordResetResult::Success;
            });
            $handler = new ResetPasswordHandler($service, $responses);
            $request = (new ServerRequest('POST', '/reset-password'))->withParsedBody([
                'token' => TokenCredential::generate()->toString(),
                'password' => 'new-password',
                'passwordConfirmation' => 'new-password',
            ]);
        }

        $failureObserved = null;
        $response = null;

        try {
            $response = $handler->handle($request);
        } catch (\RuntimeException $exception) {
            $failureObserved = $exception;
        }

        if (!in_array($mode, ['complete', 'partial'], true)) {
            self::assertInstanceOf(\RuntimeException::class, $failureObserved, 'Incomplete response must not be returned as success.');
            self::assertNull($response);
            self::assertSame(0, $transitions);
            if ($mode === 'header-failure') {
                self::assertInstanceOf(\Componenta\Auth\Http\Exception\TransportException::class, $failureObserved);
                self::assertSame('Could not apply authentication response headers.', $failureObserved->getMessage());
            } else {
                self::assertSame('Could not write a complete authentication response.', $failureObserved->getMessage());
            }
            self::assertNull($failureObserved->getPrevious());
            if ($mode === 'not-writable') {
                self::assertSame('', $sink->body);
            }

            return;
        }

        self::assertNull($failureObserved);
        self::assertInstanceOf(ResponseInterface::class, $response);
        self::assertSame(200, $response->getStatusCode());
        self::assertJson((string) $response->getBody());
        self::assertSame(
            ['message' => $operation === 'request'
                ? 'If the account exists, a reset link has been sent.'
                : 'Password has been reset successfully.'],
            json_decode((string) $response->getBody(), true, flags: JSON_THROW_ON_ERROR),
        );
        self::assertSame('application/json', $response->getHeaderLine('Content-Type'));
        self::assertSame('no-cache', $response->getHeaderLine('Pragma'));
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        self::assertSame(1, $transitions);
    }
}
