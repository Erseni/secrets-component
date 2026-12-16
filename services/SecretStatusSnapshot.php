<?php

declare(strict_types=1);

namespace esn\components\secrets\services;

use DateTime;

final readonly class SecretStatusSnapshot
{
    public function __construct(
        public string $kind,
        public string $status,
        public DateTime $createdAt,
        public DateTime $expiresAt,
        public ?DateTime $fulfilledAt,
        public ?DateTime $retrievedAt,
        public bool $passwordProtected = false,
    ) {}
}
