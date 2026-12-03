<?php

declare(strict_types=1);

namespace esn\components\secrets\input;

use esn\components\secrets\Base64Url;

final readonly class SecretAttachment
{
    public function __construct(
        public ?string $ciphertext,
        public ?string $nonce,
        public ?string $meta,
    ) {}

    public function isPresent(): bool
    {
        return $this->ciphertext !== null || $this->nonce !== null || $this->meta !== null;
    }

    public function decodedCiphertext(): ?string
    {
        return $this->ciphertext === null ? null : Base64Url::decode($this->ciphertext);
    }

    public function decodedNonce(): ?string
    {
        return $this->nonce === null ? null : Base64Url::decode($this->nonce);
    }

    public function decodedMeta(): ?string
    {
        return $this->meta === null ? null : Base64Url::decode($this->meta);
    }
}
