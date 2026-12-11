<?php

declare(strict_types=1);

namespace Componenta\Auth\Password;

use Componenta\Identity\IdentityByIdentifierProviderInterface;
use Componenta\Identity\IdentityInterface;

interface PasswordIdentityProviderInterface extends IdentityByIdentifierProviderInterface
{
    public function findByIdentity(
        string $identity,
    ): null|(IdentityInterface&PasswordHashAwareInterface);
}
