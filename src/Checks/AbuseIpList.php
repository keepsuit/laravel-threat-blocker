<?php

namespace Keepsuit\ThreatBlocker\Checks;

use Illuminate\Support\Collection;
use Keepsuit\ThreatBlocker\Contracts\SourceUpdatable;
use Keepsuit\ThreatBlocker\Enums\AbuseIpSource;
use Keepsuit\ThreatBlocker\Support\RemoteListCache;

class AbuseIpList implements SourceUpdatable
{
    public const string LIST_CACHE_KEY = 'abuseip-list';

    /**
     * @var array<int|string, true>|null
     */
    protected ?array $abuseIpList = null;

    /**
     * @param  string[]  $blacklist
     * @param  string[]  $whitelist
     */
    public function __construct(
        protected RemoteListCache $remoteListCache,
        public readonly string $sourceUrl,
        public readonly array $blacklist = [],
        public readonly array $whitelist = ['127.0.0.1'],
    ) {}

    /**
     * Builds the list from the `AbuseIpDetector` config options.
     */
    public static function fromOptions(RemoteListCache $remoteListCache, array $options): self
    {
        return new self(
            $remoteListCache,
            is_string($options['source'] ?? null) ? $options['source'] : AbuseIpSource::Days60->url(),
            is_array($options['blacklist'] ?? null) ? array_values(array_filter($options['blacklist'], is_string(...))) : [],
            is_array($options['whitelist'] ?? null) ? array_values(array_filter($options['whitelist'], is_string(...))) : ['127.0.0.1'],
        );
    }

    /**
     * Whitelisted IPs are never contained. The AbuseIPDB source is looked up for IPv4 only.
     */
    public function contains(string $ip): bool
    {
        if (in_array($ip, $this->whitelist, true)) {
            return false;
        }

        if ($this->isBlacklisted($ip)) {
            return true;
        }

        $longIp = ip2long($ip);

        return $longIp !== false && isset($this->listedIps()[$longIp]);
    }

    public function isBlacklisted(string $ip): bool
    {
        return in_array($ip, $this->blacklist, true);
    }

    /**
     * The AbuseIPDB source as IPv4 longs in the keys.
     *
     * @return array<int|string, true>
     */
    public function listedIps(): array
    {
        return $this->abuseIpList ??= $this->remoteListCache->get(
            static::LIST_CACHE_KEY,
            $this->sourceUrl,
            static::class,
            $this->parseAbuseIpDatabase(...),
        );
    }

    public function updateSource(): void
    {
        $this->remoteListCache->update(
            static::LIST_CACHE_KEY,
            $this->sourceUrl,
            $this->parseAbuseIpDatabase(...),
        );

        $this->abuseIpList = null;
    }

    /**
     * @return array<int,int>
     */
    protected function parseAbuseIpDatabase(string $body): array
    {
        return Collection::make(explode(PHP_EOL, $body))
            ->map(fn (string $line) => explode(' ', ltrim($line), limit: 2)[0])
            ->filter(fn (string $line) => filter_var($line, FILTER_VALIDATE_IP) !== false)
            ->map(fn (string $ip) => ip2long($ip))
            ->filter(fn (false|int $longIp) => $longIp !== false)
            ->values()
            ->all();
    }
}
