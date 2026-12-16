<?php

declare(strict_types=1);

namespace esn\components\secrets\controller\api;

use esn\components\secrets\services\SecretService;
use esn\core\Environment;
use esn\core\helper\ArrayHelper;
use esn\core\http\controller\ApiResult;
use esn\core\http\controller\attributes\Access;
use esn\core\http\controller\attributes\AccessRule;
use esn\core\http\controller\attributes\HttpRoute;
use esn\core\http\Http;
use esn\core\http\Request;
use esn\core\http\RouteOnlyIn;
use esn\core\security\RateLimitReset;
use rg\injektor\attributes\Inject;

#[RouteOnlyIn(Environment::ENV_DEV, Environment::ENV_STAGING, Environment::ENV_TEST)]
#[Access(AccessRule::Guard, 'resetAllowed')]
class ResetRateLimit
{
    #[Inject]
    public function __construct(
        private readonly RateLimitReset $rateLimitReset,
        private readonly Request $request,
    ) {}

    public function resetAllowed(): bool
    {
        return $this->rateLimitReset->isAllowed(self::class, $this->request);
    }

    #[HttpRoute(Http::METHOD_POST, '/api/secrets/test/reset-rate-limit')]
    public function reset(): ApiResult
    {
        return $this->rateLimitReset->reset($this->request, ArrayHelper::values(SecretService::RATE_LIMIT_KEY_PREFIXES));
    }
}
