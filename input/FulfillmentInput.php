<?php

declare(strict_types=1);

namespace esn\components\secrets\input;

use esn\components\secrets\Base64Url;
use esn\components\secrets\forms\SecretsValidators;
use esn\components\secrets\services\SecretService;
use Symfony\Component\Validator\Constraints as Assert;
use Symfony\Component\Validator\Context\ExecutionContextInterface;

final readonly class FulfillmentInput
{
    public function __construct(
        private string $filler_pub,
        private string $ciphertext,
        private string $nonce,
        private ?string $attachment_ciphertext,
        private ?string $attachment_nonce,
        private ?string $attachment_meta,
    ) {}

    public function getFillerPublicKey(): string
    {
        return Base64Url::decode($this->filler_pub) ?? '';
    }

    public function getCiphertext(): string
    {
        return Base64Url::decode($this->ciphertext) ?? '';
    }

    public function getNonce(): string
    {
        return Base64Url::decode($this->nonce) ?? '';
    }

    public function getAttachment(): SecretAttachment
    {
        return new SecretAttachment($this->attachment_ciphertext, $this->attachment_nonce, $this->attachment_meta);
    }

    #[Assert\Callback]
    public function validateEncoding(ExecutionContextInterface $context): void
    {
        SecretsValidators::rejectInvalidBase64($context, 'filler_pub', SecretsValidators::validateBase64Exact($this->filler_pub, SecretService::PUBKEY_LENGTH));
        SecretsValidators::rejectInvalidBase64($context, 'ciphertext', SecretsValidators::validateBase64($this->ciphertext, 1, SecretService::MAX_CIPHERTEXT_BYTES));
        SecretsValidators::rejectInvalidBase64($context, 'nonce', SecretsValidators::validateBase64Exact($this->nonce, SecretService::NONCE_LENGTH));
    }
}
