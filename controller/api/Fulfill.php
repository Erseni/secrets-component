<?php

declare(strict_types=1);

namespace esn\components\secrets\controller\api;

use esn\components\secrets\forms\SecretsValidators;
use esn\components\secrets\input\FulfillmentInput;
use esn\components\secrets\SecretLogger;
use esn\components\secrets\SecretsHookDispatchTrait;
use esn\components\secrets\services\SecretService;
use esn\core\http\ApiApplication;
use esn\core\http\FormValidation;
use esn\core\http\Http;
use esn\core\http\RateLimit;
use esn\core\http\RateLimitConfig;
use esn\core\http\Route;
use esn\core\input\ReadsInput;
use InvalidArgumentException;
use rg\injektor\attributes\Inject;
use rg\injektor\attributes\Service;
use Throwable;
use esn\components\secrets\entities\SecretRequest;
use esn\core\security\PubliclyAccessibleEndpoint;

#[Service]
class Fulfill extends ApiApplication implements FormValidation, RateLimit, PubliclyAccessibleEndpoint
{
    use SecretsHookDispatchTrait;
    use ReadsInput;

    #[Inject]
    protected SecretService $secretService;

    #[Inject]
    protected SecretLogger $secretLogger;

    private ?SecretRequest $secretRequest = null;

    private bool $secretRequestLoaded = false;

    public function getRoutes(): array
    {
        return [
            new Route(Http::METHOD_POST, '/api/secrets/requests/{token:[A-Za-z0-9_-]{22}}/fulfill'),
        ];
    }

    public function hasAccess(): bool
    {
        return true;
    }

    public function getRateLimit(): RateLimitConfig
    {
        return new RateLimitConfig(
            keyPrefix: 'secrets:fulfill',
            perIpLimit: SecretService::RATE_LIMIT_WRITE_PER_MINUTE,
            globalLimit: SecretService::RATE_LIMIT_GLOBAL_WRITE_PER_MINUTE,
            windowSeconds: SecretService::RATE_LIMIT_WINDOW_SECONDS,
            recordOnlyOnSuccess: false,
        );
    }

    public function validate(): array
    {
        $errors = $this->inputErrors(FulfillmentInput::class);
        if ($errors !== []) {
            return $errors;
        }

        $maxAttachmentBytes = $this->getMaxAttachmentBytes();
        if ($maxAttachmentBytes === null) {
            return [];
        }

        return SecretsValidators::validateAttachmentFields($this->input(FulfillmentInput::class)->getAttachment(), $maxAttachmentBytes);
    }

    private function getMaxAttachmentBytes(): ?int
    {
        return $this->loadSecretRequest()?->getMaxAttachmentBytes();
    }

    private function loadSecretRequest(): ?SecretRequest
    {
        if (! $this->secretRequestLoaded) {
            $this->secretRequest = $this->secretService->getRequest((string) $this->request->getPathParam('token'));
            $this->secretRequestLoaded = true;
        }

        return $this->secretRequest;
    }

    public function getData(): array
    {
        try {
            $token = (string) $this->request->getPathParam('token');
            $input = $this->input(FulfillmentInput::class);
            $attachment = $input->getAttachment();

            $success = $this->secretService->fulfillRequest(
                $token,
                $input->getFillerPublicKey(),
                $input->getCiphertext(),
                $input->getNonce(),
                $attachment->decodedCiphertext(),
                $attachment->decodedNonce(),
                $attachment->decodedMeta(),
                $this->getMaxAttachmentBytes() ?? 0,
            );

            if (! $success) {
                $this->httpStatusCode = Http::NOT_FOUND;

                return $this->showErrorMessage('Unable to fulfill request');
            }

            $this->notifyStatusChanged($token, SecretService::STATUS_FULFILLED);

            return [
                'fulfilled' => true,
            ];
        } catch (InvalidArgumentException $e) {
            $this->httpStatusCode = Http::BAD_REQUEST;
            $this->secretLogger->logException($e);

            return $this->showErrorMessage('Invalid request');
        } catch (Throwable $e) {
            $this->secretLogger->logException($e);

            return $this->showErrorMessage('Unable to fulfill request');
        }
    }
}
