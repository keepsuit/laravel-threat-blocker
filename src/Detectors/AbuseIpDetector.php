<?php

namespace Keepsuit\ThreatBlocker\Detectors;

use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Keepsuit\ThreatBlocker\Checks\AbuseIpList;
use Keepsuit\ThreatBlocker\Contracts\AppliesToRequest;
use Keepsuit\ThreatBlocker\Contracts\Detector;
use Keepsuit\ThreatBlocker\Contracts\SourceUpdatable;
use Keepsuit\ThreatBlocker\Enums\HttpMethod;
use Keepsuit\ThreatBlocker\Exceptions\ThreatDetectedException;

class AbuseIpDetector implements AppliesToRequest, Detector, SourceUpdatable
{
    public const string LIST_CACHE_KEY = AbuseIpList::LIST_CACHE_KEY;

    protected string $sourceUrl;

    /**
     * @var string[]
     */
    protected array $blacklistIps;

    /**
     * @var string[]
     */
    protected array $whitelistIps;

    /**
     * @var HttpMethod[]
     */
    protected array $methods = HttpMethod::DEFAULT;

    public function __construct(
        protected AbuseIpList $abuseIpList,
    ) {}

    public function id(): string
    {
        return 'abuse-ip';
    }

    public function register(Application $app, array $options): void
    {
        $this->methods = HttpMethod::fromOptions($options);
        // Read-only mirrors of AbuseIpList for 1.x subclasses: changing them has no effect.
        $this->sourceUrl = $this->abuseIpList->sourceUrl;
        $this->blacklistIps = $this->abuseIpList->blacklist;
        $this->whitelistIps = $this->abuseIpList->whitelist;
    }

    public function updateSource(): void
    {
        $this->abuseIpList->updateSource();
    }

    /**
     * @return array<int|string, true>
     */
    protected function getAbuseIpList(): array
    {
        return $this->abuseIpList->listedIps();
    }

    /**
     * {@inheritDoc}
     */
    public function applies(Request $request): bool
    {
        return $request->ip() !== null && HttpMethod::matches($this->methods, $request);
    }

    public function check(Request $request): void
    {
        $ip = $request->ip();

        if ($ip === null || ! $this->applies($request) || ! $this->abuseIpList->contains($ip)) {
            return;
        }

        throw new ThreatDetectedException(
            $this->id(),
            $this->abuseIpList->isBlacklisted($ip) ? 'Blacklisted IP detected.' : 'AbuseIP database match detected.',
        );
    }
}
