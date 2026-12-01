<?php

use Keepsuit\ThreatBlocker\Checks\AbuseIpList;
use Keepsuit\ThreatBlocker\Contracts\StorageDriver;
use Keepsuit\ThreatBlocker\Detectors\AbuseIpDetector;

beforeEach(function () {
    config()->set('threat-blocker.detectors', [
        AbuseIpDetector::class => [
            'enabled' => false,
            'blacklist' => ['203.0.113.7', '2001:db8::7'],
            'whitelist' => ['1.0.170.118'],
        ],
    ]);

    app(StorageDriver::class)->set(AbuseIpList::LIST_CACHE_KEY, [
        'items' => [ip2long('1.0.170.118') => true, ip2long('198.51.100.1') => true],
        'updated_at' => now()->timestamp,
    ]);
});

test('contains an ip from the abuse list', function () {
    expect(app(AbuseIpList::class)->contains('198.51.100.1'))->toBeTrue()
        ->and(app(AbuseIpList::class)->contains('198.51.100.2'))->toBeFalse();
});

test('contains a blacklisted ip, ipv6 included', function () {
    expect(app(AbuseIpList::class)->contains('203.0.113.7'))->toBeTrue()
        ->and(app(AbuseIpList::class)->contains('2001:db8::7'))->toBeTrue();
});

test('does not contain a whitelisted ip even when it is in the abuse list', function () {
    expect(app(AbuseIpList::class)->contains('1.0.170.118'))->toBeFalse();
});

test('does not look up ipv6 addresses in the abuse list', function () {
    expect(app(AbuseIpList::class)->contains('2001:db8::1'))->toBeFalse();
});

test('updates its source', function () {
    config()->set('threat-blocker.detectors.'.AbuseIpDetector::class.'.source', 'https://example.test/ips.txt');
    Http::fake(['https://example.test/ips.txt' => Http::response("192.0.2.9 # comment\n")]);

    $list = app(AbuseIpList::class);
    $list->updateSource();

    expect($list->contains('192.0.2.9'))->toBeTrue();
});

test('resolves with defaults when the detector config is not an array', function () {
    config()->set('threat-blocker.detectors', [AbuseIpDetector::class => true]);

    expect(app(AbuseIpList::class)->contains('127.0.0.1'))->toBeFalse()
        ->and(app(AbuseIpList::class)->contains('198.51.100.1'))->toBeTrue();
});
