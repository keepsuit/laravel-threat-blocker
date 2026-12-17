<?php

namespace Keepsuit\ThreatBlocker;

use Illuminate\Foundation\Application;
use Keepsuit\Spyglass\Spyglass;
use Keepsuit\ThreatBlocker\Checks\AbuseIpList;
use Keepsuit\ThreatBlocker\Checks\AiSpamClassifier;
use Keepsuit\ThreatBlocker\Checks\EmailReputation;
use Keepsuit\ThreatBlocker\Commands\UpdateSourcesCommand;
use Keepsuit\ThreatBlocker\Contracts\Detector;
use Keepsuit\ThreatBlocker\Contracts\DnsResolver;
use Keepsuit\ThreatBlocker\Contracts\StorageDriver;
use Keepsuit\ThreatBlocker\Contracts\ThreatResponder;
use Keepsuit\ThreatBlocker\Detectors\AbuseIpDetector;
use Keepsuit\ThreatBlocker\Detectors\AiSpamDetector;
use Keepsuit\ThreatBlocker\Detectors\EmailReputationDetector;
use Keepsuit\ThreatBlocker\Spyglass\ThreatsModule;
use Keepsuit\ThreatBlocker\Support\NativeDnsResolver;
use Keepsuit\ThreatBlocker\Support\RemoteListCache;
use Spatie\LaravelPackageTools\Package;
use Spatie\LaravelPackageTools\PackageServiceProvider;

class ThreatBlockerServiceProvider extends PackageServiceProvider
{
    public function configurePackage(Package $package): void
    {
        $package
            ->name('laravel-threat-blocker')
            ->hasConfigFile()
            ->hasTranslations()
            ->hasCommands(
                UpdateSourcesCommand::class,
            );
    }

    public function packageRegistered(): void
    {
        if (class_exists(Spyglass::class)) {
            Spyglass::module(ThreatsModule::class, ['retention' => ['entries' => 7], 'truncate_ip' => false, 'counters_by_scope' => false]);
        }
    }

    public function packageBooted(): void
    {
        $this->registerBindings();
    }

    protected function registerBindings(): void
    {
        $this->app->bind(ThreatResponder::class, config('threat-blocker.responder'));
        $this->app->bind(DnsResolver::class, NativeDnsResolver::class);

        $this->app->bind(StorageDriver::class, function (Application $app) {
            $driver = $app['config']->get('threat-blocker.storage_driver');

            return match ($driver) {
                'cache' => new Storage\CacheStorageDriver($app['config']->get('threat-blocker.storage.cache')),
                default => throw new \InvalidArgumentException('Invalid storage driver specified for Threat Blocker: '.$driver),
            };
        });

        $this->app->scoped(AbuseIpList::class, fn (Application $app) => AbuseIpList::fromOptions(
            $app->make(RemoteListCache::class),
            self::detectorOptions(AbuseIpDetector::class),
        ));

        $this->app->scoped(EmailReputation::class, fn (Application $app) => EmailReputation::fromOptions(
            $app->make(RemoteListCache::class),
            $app->make(StorageDriver::class),
            $app->make(DnsResolver::class),
            self::detectorOptions(EmailReputationDetector::class),
        ));

        $this->app->bind(AiSpamClassifier::class, fn () => AiSpamClassifier::fromOptions(
            self::detectorOptions(AiSpamDetector::class),
        ));

        $this->app->scoped(ThreatBlocker::class, function (Application $app) {
            $threatBlocker = new ThreatBlocker(
                config('threat-blocker.enabled', true)
            );

            foreach (config('threat-blocker.detectors') as $key => $options) {
                if (is_string($key) && $options === false) {
                    continue;
                }

                if (is_array($options) && ! ($options['enabled'] ?? true)) {
                    continue;
                }

                $detector = $app->make(is_string($key) ? $key : $options);

                if (! $detector instanceof Detector) {
                    continue;
                }

                $options = is_array($options) ? $options : [];
                $options['methods'] ??= config('threat-blocker.methods');

                $detector->register($app, $options);

                $threatBlocker->addDetector($detector);
            }

            return $threatBlocker;
        });
    }

    /**
     * A detector's config options, also used by the checks it wraps.
     */
    protected static function detectorOptions(string $detector): array
    {
        $options = config('threat-blocker.detectors.'.$detector);

        return is_array($options) ? $options : [];
    }
}
