<?php

declare(strict_types=1);

namespace esn\components\secrets\input;

use esn\components\secrets\Base64Url;
use esn\components\secrets\forms\SecretsValidators;
use esn\components\secrets\services\SecretService;
use Symfony\Component\Validator\Constraints as Assert;
use Symfony\Component\Validator\Context\ExecutionContextInterface;

final readonly class SecretRequestInput
{
    public function __construct(
        private string $requester_pub,
        private int $ttl_seconds,
        private bool $attachments_allowed = false,
    ) {}

    public function getRequesterPublicKey(): string
    {
        return Base64Url::decode($this->requester_pub) ?? '';
    }

    public function getTtlSeconds(): int
    {
        return $this->ttl_seconds;
    }

    public function allowsAttachments(): bool
    {
        return $this->attachments_allowed;
    }

    #[Assert\Callback]
    public function validateEncoding(ExecutionContextInterface $context): void
    {
        SecretsValidators::rejectInvalidBase64($context, 'requester_pub', SecretsValidators::validateBase64Exact($this->requester_pub, SecretService::PUBKEY_LENGTH));
    }
}
