<?php

declare(strict_types=1);

namespace esn\components\secrets\forms;

use esn\components\secrets\Base64Url;
use esn\components\secrets\input\SecretAttachment;
use esn\components\secrets\services\SecretService;
use esn\core\helper\StringHelper;
use Symfony\Component\Validator\Context\ExecutionContextInterface;

final class SecretsValidators
{
    public static function validateBase64(mixed $value, int $minBytes, int $maxBytes): ?string
    {
        if (!StringHelper::isString($value)) {
            return 'Must be a string';
        }
        $decoded = Base64Url::decode($value);
        if ($decoded === null) {
            return 'Must be valid base64';
        }
        $len = StringHelper::length($decoded);
        if ($len < $minBytes || $len > $maxBytes) {
            return 'Invalid byte length';
        }
        return null;
    }

    public static function validateBase64Exact(mixed $value, int $expectedBytes): ?string
    {
        if (!StringHelper::isString($value)) {
            return 'Must be a string';
        }
        $decoded = Base64Url::decode($value);
        if ($decoded === null) {
            return 'Must be valid base64';
        }
        if (StringHelper::length($decoded) !== $expectedBytes) {
            return 'Expected ' . $expectedBytes . ' bytes';
        }
        return null;
    }

    public static function rejectInvalidBase64(ExecutionContextInterface $context, string $field, ?string $error): void
    {
        if ($error !== null) {
            $context->buildViolation($error)->atPath($field)->addViolation();
        }
    }

    /**
     * @return array<string, string>
     */
    public static function validateAttachmentFields(SecretAttachment $attachment, int $maxAttachmentBytes): array
    {
        $errors = [];

        if (! $attachment->isPresent()) {
            return $errors;
        }
        $attachmentCiphertext = $attachment->ciphertext;
        $attachmentNonce = $attachment->nonce;
        $attachmentMeta = $attachment->meta;

        if ($maxAttachmentBytes <= 0) {
            $errors['attachment'] = 'attachments_not_allowed';

            return $errors;
        }

        if ($attachmentCiphertext === null) {
            $errors['attachment_ciphertext'] = 'Required when attachment present';
        } else {
            $ciphertextError = self::exceedsEncodedLimit($attachmentCiphertext, $maxAttachmentBytes)
                ? 'Invalid byte length'
                : self::validateBase64($attachmentCiphertext, 1, $maxAttachmentBytes);
            if ($ciphertextError !== null) {
                $errors['attachment_ciphertext'] = $ciphertextError;
            }
        }

        if ($attachmentNonce === null) {
            $errors['attachment_nonce'] = 'Required when attachment present';
        } else {
            $nonceError = self::validateBase64Exact($attachmentNonce, SecretService::NONCE_LENGTH);
            if ($nonceError !== null) {
                $errors['attachment_nonce'] = $nonceError;
            }
        }

        if ($attachmentMeta === null) {
            $errors['attachment_meta'] = 'Required when attachment present';
        } else {
            $metaError = self::exceedsEncodedLimit($attachmentMeta, SecretService::MAX_ATTACHMENT_META_BYTES)
                ? 'Invalid byte length'
                : self::validateBase64($attachmentMeta, 1, SecretService::MAX_ATTACHMENT_META_BYTES);
            if ($metaError !== null) {
                $errors['attachment_meta'] = $metaError;
            }
        }

        return $errors;
    }

    private static function exceedsEncodedLimit(mixed $value, int $maxBytes): bool
    {
        if (! StringHelper::isString($value)) {
            return false;
        }

        return StringHelper::length($value) > intdiv($maxBytes * 4, 3) + 4;
    }

    public static function validateTtl(mixed $value, int $maxSeconds = SecretService::DEFAULT_MAX_TTL_SECONDS): ?string
    {
        if (!is_numeric($value)) {
            return 'Must be a number';
        }
        $int = (int) $value;
        if ($int < 60 || $int > $maxSeconds) {
            return 'ttl_seconds out of range';
        }
        return null;
    }
}
