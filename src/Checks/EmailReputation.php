<?php

namespace Keepsuit\ThreatBlocker\Checks;

use Keepsuit\ThreatBlocker\Contracts\DnsResolver;
use Keepsuit\ThreatBlocker\Contracts\SourceUpdatable;
use Keepsuit\ThreatBlocker\Contracts\StorageDriver;
use Keepsuit\ThreatBlocker\Enums\EmailRejection;
use Keepsuit\ThreatBlocker\Enums\EmailReputationSource;
use Keepsuit\ThreatBlocker\Support\RemoteListCache;

class EmailReputation implements SourceUpdatable
{
    public const string LIST_CACHE_KEY = 'email-reputation-domains';

    /**
     * @var array<int|string, true>|null
     */
    protected ?array $disposableDomains = null;

    /**
     * @var string[]
     */
    protected array $blacklist;

    /**
     * @var string[]
     */
    protected array $whitelist;

    /**
     * @param  string[]  $blacklist
     * @param  string[]  $whitelist
     */
    public function __construct(
        protected RemoteListCache $remoteListCache,
        protected StorageDriver $storage,
        protected DnsResolver $dnsResolver,
        protected string $sourceUrl,
        protected bool $checkMx = true,
        protected int $mxCacheTtl = 86400,
        array $blacklist = [],
        array $whitelist = [],
    ) {
        $this->blacklist = $this->normalizeDomains($blacklist);
        $this->whitelist = $this->normalizeDomains($whitelist);
    }

    /**
     * Builds the check from the `EmailReputationDetector` config options.
     */
    public static function fromOptions(RemoteListCache $remoteListCache, StorageDriver $storage, DnsResolver $dnsResolver, array $options): self
    {
        $mxCacheTtl = $options['mx_cache_ttl'] ?? null;

        return new self(
            $remoteListCache,
            $storage,
            $dnsResolver,
            is_string($options['source'] ?? null) ? $options['source'] : EmailReputationSource::DisposableEmailDomains->url(),
            ($options['check_mx'] ?? true) === true,
            is_int($mxCacheTtl) ? max(0, $mxCacheTtl) : 86400,
            is_array($options['blacklist'] ?? null) ? $options['blacklist'] : [],
            is_array($options['whitelist'] ?? null) ? $options['whitelist'] : [],
        );
    }

    /**
     * Null when the email is reputable, has no domain, or its DNS lookup failed. Syntax is left to the `email` rule,
     * whose RFC mode accepts addresses that FILTER_VALIDATE_EMAIL rejects.
     */
    public function check(string $email): ?EmailRejection
    {
        $domain = static::domainOf($email);

        if ($domain === null || $domain === '' || in_array($domain, $this->whitelist, true)) {
            return null;
        }

        return match (true) {
            in_array($domain, $this->blacklist, true) => EmailRejection::Blacklisted,
            isset($this->disposableDomains()[$domain]) => EmailRejection::Disposable,
            $this->checkMx && $this->acceptsMail($domain) === false => EmailRejection::NoMx,
            default => null,
        };
    }

    public static function domainOf(string $email): ?string
    {
        $atPosition = strrpos($email, '@');

        if ($atPosition === false) {
            return null;
        }

        return rtrim(strtolower(substr($email, $atPosition + 1)), '.');
    }

    public function updateSource(): void
    {
        $this->remoteListCache->update(
            static::LIST_CACHE_KEY,
            $this->sourceUrl,
            $this->parseDisposableDomains(...),
        );

        $this->disposableDomains = null;
    }

    /**
     * Null when the DNS lookup failed: the email is accepted and the result is not cached.
     */
    protected function acceptsMail(string $domain): ?bool
    {
        $cacheKey = 'email-reputation-mx-'.sha1($domain);
        $cached = $this->storage->get($cacheKey);

        if ($cached !== null) {
            return (bool) $cached;
        }

        $acceptsMail = $this->dnsResolver->acceptsMail($domain);

        if ($acceptsMail !== null) {
            $this->storage->set($cacheKey, $acceptsMail, $this->mxCacheTtl);
        }

        return $acceptsMail;
    }

    /**
     * @return array<int|string, true>
     */
    protected function disposableDomains(): array
    {
        return $this->disposableDomains ??= $this->remoteListCache->get(
            static::LIST_CACHE_KEY,
            $this->sourceUrl,
            static::class,
            $this->parseDisposableDomains(...),
        );
    }

    /**
     * @return string[]
     */
    protected function parseDisposableDomains(string $body): array
    {
        $domains = [];

        foreach (preg_split('/\R/', $body) ?: [] as $line) {
            $domain = strtolower(trim($line));

            if ($domain === '' || str_starts_with($domain, '#')) {
                continue;
            }

            if (filter_var('user@'.$domain, FILTER_VALIDATE_EMAIL) !== false) {
                $domains[] = $domain;
            }
        }

        return array_values(array_unique($domains));
    }

    /**
     * @return string[]
     */
    protected function normalizeDomains(array $domains): array
    {
        return array_values(array_unique(array_map(
            fn (string $domain): string => rtrim(strtolower(trim($domain)), '.'),
            array_filter($domains, is_string(...)),
        )));
    }
}
