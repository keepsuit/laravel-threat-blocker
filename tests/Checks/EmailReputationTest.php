<?php

use Illuminate\Support\Facades\Http;
use Keepsuit\ThreatBlocker\Checks\EmailReputation;
use Keepsuit\ThreatBlocker\Contracts\DnsResolver;
use Keepsuit\ThreatBlocker\Detectors\EmailReputationDetector;
use Keepsuit\ThreatBlocker\Enums\EmailRejection;

beforeEach(function () {
    config()->set('threat-blocker.detectors', [
        EmailReputationDetector::class => [
            'enabled' => false,
            'source' => 'https://example.test/disposable-domains.txt',
            'blacklist' => ['blocked.example'],
            'whitelist' => ['trusted.example'],
        ],
    ]);

    Http::fake([
        'https://example.test/disposable-domains.txt' => Http::response("disposable.example\ntrusted.example\n"),
    ]);

    app()->bind(DnsResolver::class, fn () => new class implements DnsResolver
    {
        public function acceptsMail(string $domain): ?bool
        {
            return match ($domain) {
                'no-mail.example' => false,
                'flaky.example' => null,
                default => true,
            };
        }
    });
});

test('rejects an email by reason', function (string $email, EmailRejection $rejection) {
    expect(app(EmailReputation::class)->check($email))->toBe($rejection);
})->with([
    'blacklisted' => ['user@Blocked.Example', EmailRejection::Blacklisted],
    'blacklisted, accented local part accepted by the email rule' => ['josé@blocked.example', EmailRejection::Blacklisted],
    'disposable' => ['user@disposable.example', EmailRejection::Disposable],
    'no mx' => ['user@no-mail.example', EmailRejection::NoMx],
]);

test('accepts a reputable email', function (string $email) {
    expect(app(EmailReputation::class)->check($email))->toBeNull();
})->with([
    'reputable' => ['user@company.example'],
    'whitelisted, even if disposable' => ['user@trusted.example'],
    'invalid, left to the email rule' => ['not-an-email'],
    'dns lookup failed' => ['user@flaky.example'],
]);

test('does not check mx when disabled in the config', function () {
    config()->set('threat-blocker.detectors.'.EmailReputationDetector::class.'.check_mx', false);

    expect(app(EmailReputation::class)->check('user@no-mail.example'))->toBeNull();
});

test('resolves from the package config even when the detector is disabled', function () {
    config()->set('threat-blocker.detectors', [
        EmailReputationDetector::class => [
            'enabled' => false,
            'source' => 'https://example.test/disposable-domains.txt',
            'check_mx' => false,
            'blacklist' => ['Other.Example.'],
        ],
    ]);

    expect(app(EmailReputation::class)->check('user@other.example'))->toBe(EmailRejection::Blacklisted)
        ->and(app(EmailReputation::class)->check('user@no-mail.example'))->toBeNull();
});

test('updates its source', function () {
    Http::fake(['https://example.test/other.txt' => Http::response("fresh.example\n")]);
    config()->set('threat-blocker.detectors.'.EmailReputationDetector::class.'.source', 'https://example.test/other.txt');

    $reputation = app(EmailReputation::class);
    $reputation->updateSource();

    expect($reputation->check('user@fresh.example'))->toBe(EmailRejection::Disposable);
});
