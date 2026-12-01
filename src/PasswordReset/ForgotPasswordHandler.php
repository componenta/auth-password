<?php

declare(strict_types=1);

namespace Componenta\Auth\Password\PasswordReset;

use Componenta\Auth\Http\CredentialResponseHeaders;
use Componenta\Auth\Http\JsonResponseBody;
use Componenta\Auth\Token\TokenPurpose;
use Componenta\Auth\Token\TokenRequest;
use Componenta\Auth\Token\TokenRequestQueueInterface;
use InvalidArgumentException;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

final readonly class ForgotPasswordHandler implements RequestHandlerInterface
{
    public function __construct(
        private TokenRequestQueueInterface $queue,
        private ResponseFactoryInterface $responses,
    ) {}

    #[\Override]
    public function handle(
        #[\SensitiveParameter]
        ServerRequestInterface $request,
    ): ResponseInterface {
        $body = $request->getParsedBody();
        $identity = is_array($body) ? ($body['email'] ?? null) : null;

        if (!is_string($identity)) {
            return $this->json(400, ['error' => 'invalid_email']);
        }

        try {
            $work = new TokenRequest(
                identity: $identity,
                purpose: new TokenPurpose('password_reset'),
            );
        } catch (InvalidArgumentException) {
            return $this->json(400, ['error' => 'invalid_email']);
        }

        $response = $this->json(200, [
            'message' => 'If the account exists, a reset link has been sent.',
        ]);

        $this->queue->enqueue($work);

        return $response;
    }

    /** @param array<string, mixed> $data */
    private function json(int $status, array $data): ResponseInterface
    {
        $response = $this->responses->createResponse($status);
        JsonResponseBody::write($response, $data);

        return CredentialResponseHeaders::applyJson($response);
    }
}
