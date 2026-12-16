<?php

declare(strict_types=1);

namespace esn\components\secrets\input;

use esn\components\secrets\Base64Url;
use esn\components\secrets\forms\SecretsValidators;
use esn\components\secrets\services\SecretService;
use Symfony\Component\Validator\Constraints as Assert;
use Symfony\Component\Validator\Context\ExecutionContextInterface;

final readonly class SecretInput
{
    public function __construct(
        private string $ciphertext,
        private string $nonce,
        private int $ttl_seconds,
        private ?string $attachment_ciphertext,
        private ?string $attachment_nonce,
        private ?string $attachment_meta,
        private bool $password_protected = false,
    ) {}

    public function getEncodedCiphertext(): string
    {
        return $this->ciphertext;
    }

    public function getCiphertext(): string
    {
        return Base64Url::decode($this->ciphertext) ?? '';
    }

    public function getNonce(): string
    {
        return Base64Url::decode($this->nonce) ?? '';
    }

    public function getTtlSeconds(): int
    {
        return $this->ttl_seconds;
    }

    public function isPasswordProtected(): bool
    {
        return $this->password_protected;
    }

    public function getAttachment(): SecretAttachment
    {
        return new SecretAttachment($this->attachment_ciphertext, $this->attachment_nonce, $this->attachment_meta);
    }

    #[Assert\Callback]
    public function validateEncoding(ExecutionContextInterface $context): void
    {
        SecretsValidators::rejectInvalidBase64($context, 'nonce', SecretsValidators::validateBase64Exact($this->nonce, SecretService::NONCE_LENGTH));
    }
}
