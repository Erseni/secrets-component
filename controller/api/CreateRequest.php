<?php

declare(strict_types=1);

namespace esn\components\secrets\controller\api;

use DateInterval;
use DateTime;
use DateTimeZone;
use esn\components\secrets\forms\SecretsValidators;
use esn\components\secrets\input\SecretRequestInput;
use esn\components\secrets\SecretLogger;
use esn\components\secrets\SecretsApiKeyAccessTrait;
use esn\components\secrets\SecretsHookDispatchTrait;
use esn\components\secrets\SecretsLimitsInterface;
use esn\components\secrets\services\SecretsApiKeyService;
use esn\components\secrets\services\SecretService;
use esn\core\http\ApiApplication;
use esn\core\http\FormValidation;
use esn\core\http\Http;
use esn\core\http\ProofOfWork;
use esn\core\http\ProofOfWorkConfig;
use esn\core\http\RateLimit;
use esn\core\http\RateLimitConfig;
use esn\core\http\Route;
use esn\core\input\ReadsInput;
use esn\core\security\CsrfExemptEndpoint;
use esn\core\security\PubliclyAccessibleEndpoint;
use InvalidArgumentException;
use rg\injektor\attributes\Inject;
use rg\injektor\attributes\Service;
use Throwable;

#[Service]
class CreateRequest extends ApiApplication implements FormValidation, ProofOfWork, RateLimit, PubliclyAccessibleEndpoint, CsrfExemptEndpoint
{
    use SecretsApiKeyAccessTrait;
    use SecretsHookDispatchTrait;
    use ReadsInput;

    #[Inject]
    protected SecretService $secretService;

    #[Inject]
    protected SecretLogger $secretLogger;

    #[Inject]
    protected SecretsApiKeyService $secretsApiKeyService;

    public function getRoutes(): array
    {
        return [
            new Route(Http::METHOD_POST, '/api/secrets/requests'),
        ];
    }

    public function hasAccess(): bool
    {
        return true;
    }

    public function getRateLimit(): RateLimitConfig
    {
        return new RateLimitConfig(
            keyPrefix: 'secrets:create-request',
            perIpLimit: SecretService::RATE_LIMIT_WRITE_PER_MINUTE,
            globalLimit: SecretService::RATE_LIMIT_GLOBAL_WRITE_PER_MINUTE,
            windowSeconds: SecretService::RATE_LIMIT_WINDOW_SECONDS,
            recordOnlyOnSuccess: false,
        );
    }

    public function getProofOfWorkConfig(): ProofOfWorkConfig
    {
        return new ProofOfWorkConfig(
            difficulty: SecretService::POW_DIFFICULTY_BITS,
            windowSeconds: SecretService::POW_WINDOW_SECONDS,
        );
    }

    public function validate(): array
    {
        $apiKeyErrors = $this->validateApiKey();
        if ($apiKeyErrors !== []) {
            return $apiKeyErrors;
        }

        $errors = $this->inputErrors(SecretRequestInput::class);
        if ($errors !== []) {
            return $errors;
        }

        $ttlError = SecretsValidators::validateTtl($this->input(SecretRequestInput::class)->getTtlSeconds(), $this->getMaxTtlSeconds());
        if ($ttlError !== null) {
            return ['ttl_seconds' => $ttlError];
        }

        return [];
    }

    private function getMaxTtlSeconds(): int
    {
        if ($this->projectConfig instanceof SecretsLimitsInterface) {
            return $this->projectConfig->getMaxTtlSeconds();
        }

        return SecretService::DEFAULT_MAX_TTL_SECONDS;
    }

    private function getMaxAttachmentBytes(): int
    {
        if ($this->projectConfig instanceof SecretsLimitsInterface) {
            return $this->projectConfig->getMaxAttachmentBytes();
        }

        return SecretService::DEFAULT_MAX_ATTACHMENT_BYTES;
    }

    private function resolveRequestMaxAttachmentBytes(SecretRequestInput $input): int
    {
        if (! $input->allowsAttachments()) {
            return 0;
        }

        return max(0, $this->getMaxAttachmentBytes());
    }

    public function getData(): array
    {
        try {
            $input = $this->input(SecretRequestInput::class);
            $requesterPub = $input->getRequesterPublicKey();
            $ttl = $input->getTtlSeconds();

            $expiresAt = new DateTime('now', new DateTimeZone('UTC'));
            $expiresAt->add(new DateInterval('PT' . $ttl . 'S'));

            $quotaDenial = $this->reserveApiKeyQuota();
            if ($quotaDenial !== null) {
                return $quotaDenial;
            }

            $maxAttachmentBytes = $this->resolveRequestMaxAttachmentBytes($input);

            $request = $this->secretService->createRequest($requesterPub, $expiresAt, $maxAttachmentBytes);

            $this->notifyRequestCreated($request->getToken());

            return [
                'token' => $request->getToken(),
                'expires_at' => $request->getExpiresAt()->format(DATE_ATOM),
                'max_attachment_bytes' => $request->getMaxAttachmentBytes(),
            ];
        } catch (InvalidArgumentException $e) {
            $this->httpStatusCode = Http::BAD_REQUEST;
            $this->secretLogger->logException($e);

            return $this->showErrorMessage('Invalid request');
        } catch (Throwable $e) {
            $this->secretLogger->logException($e);

            return $this->showErrorMessage('Unable to create secret request');
        }
    }
}
