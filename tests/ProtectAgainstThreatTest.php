<?php

use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Keepsuit\ThreatBlocker\Contracts\Detector;
use Keepsuit\ThreatBlocker\Contracts\DnsResolver;
use Keepsuit\ThreatBlocker\Contracts\StorageDriver;
use Keepsuit\ThreatBlocker\Detectors\AbuseIpDetector;
use Keepsuit\ThreatBlocker\Detectors\BotSignatureDetector;
use Keepsuit\ThreatBlocker\Detectors\EmailReputationDetector;
use Keepsuit\ThreatBlocker\Detectors\FormHoneypotDetector;
use Keepsuit\ThreatBlocker\Events\ThreatCheckingEvent;
use Keepsuit\ThreatBlocker\Events\ThreatDetectedEvent;
use Keepsuit\ThreatBlocker\Exceptions\ThreatDetectedException;
use Keepsuit\ThreatBlocker\Middleware\ProtectAgainstThreats;
use Keepsuit\ThreatBlocker\ThreatBlocker;
use Spatie\Honeypot\EncryptedTime;
use Spatie\TestTime\TestTime;

use function Pest\Laravel\get;
use function Pest\Laravel\post;
use function Pest\Laravel\withServerVariables;

beforeEach(function () {
    TestTime::freeze('Y-m-d H:i:s', '2025-01-01 00:00:00');

    app(StorageDriver::class)->set(AbuseIpDetector::LIST_CACHE_KEY, [
        'items' => [ip2long('1.0.170.118') => true],
        'updated_at' => now()->timestamp,
    ]);

    Route::any('test', function () {
        return 'ok';
    })->middleware(ProtectAgainstThreats::class);
});

test('safe request pass checks', function () {
    get('/test')
        ->assertOk()
        ->assertSee('ok');
});

it('allow requests when disabled', function () {
    config()->set('threat-blocker.enabled', false);

    withServerVariables(['REMOTE_ADDR' => '1.0.170.118'])
        ->get('/test')
        ->assertOk()
        ->assertSee('ok');
});

it('block request from abused ip', function () {
    config()->set('threat-blocker.methods', ['*']);

    withServerVariables(['REMOTE_ADDR' => '1.0.170.118'])
        ->get('/test')
        ->assertOk()
        ->assertDontSee('ok');
});

it('block request from blacklist', function () {
    config()->set('threat-blocker.methods', ['*']);

    config()->set('threat-blocker.detectors.Keepsuit\ThreatBlocker\Detectors\AbuseIpDetector.blacklist', [
        '10.10.10.10',
    ]);

    withServerVariables(['REMOTE_ADDR' => '10.10.10.10'])
        ->get('/test')
        ->assertOk()
        ->assertDontSee('ok');
});

it('does not check abused ips on non configured methods', function () {
    withServerVariables(['REMOTE_ADDR' => '1.0.170.118'])
        ->get('/test')
        ->assertOk()
        ->assertSee('ok');
});

it('checks abused ips on methods configured for the detector', function () {
    config()->set('threat-blocker.detectors.'.AbuseIpDetector::class.'.methods', ['GET']);

    withServerVariables(['REMOTE_ADDR' => '1.0.170.118'])
        ->get('/test')
        ->assertOk()
        ->assertDontSee('ok');
});

it('does not run body detectors on methods without a body', function () {
    config()->set('threat-blocker.detectors.'.FormHoneypotDetector::class.'.methods', ['GET']);
    config()->set('honeypot.randomize_name_field_name', false);

    post('/test', [config('honeypot.name_field_name') => 'My name'])
        ->assertOk()
        ->assertSee('ok');
});

it('runs body detectors on configured body methods', function () {
    config()->set('threat-blocker.detectors.'.FormHoneypotDetector::class.'.methods', ['PUT']);
    config()->set('honeypot.randomize_name_field_name', false);

    $this->put('/test', [config('honeypot.name_field_name') => 'My name'])
        ->assertOk()
        ->assertDontSee('ok');
});

it('dispatches the event with the exception of the detector', function () {
    Event::fake([ThreatDetectedEvent::class]);

    withServerVariables(['REMOTE_ADDR' => '1.0.170.118'])
        ->post('/test');

    Event::assertDispatched(
        ThreatDetectedEvent::class,
        fn (ThreatDetectedEvent $event) => $event->exception->detectorId === 'abuse-ip'
            && $event->exception->getMessage() === '[abuse-ip] AbuseIP database match detected.'
    );
});

it('dispatches the checking event with the detectors that apply', function () {
    Event::fake([ThreatCheckingEvent::class]);

    post('/test', ['email' => 'someone@example.com']);
    post('/test', ['name' => 'Someone']);

    Event::assertDispatchedTimes(ThreatCheckingEvent::class, 2);
    Event::assertDispatched(ThreatCheckingEvent::class, fn (ThreatCheckingEvent $event) => $event->detectors === ['abuse-ip', 'email-reputation', 'bot-signature', 'form-honeypot']);
    Event::assertDispatched(ThreatCheckingEvent::class, fn (ThreatCheckingEvent $event) => $event->detectors === ['abuse-ip', 'bot-signature', 'form-honeypot']);
});

it('checks every request with a detector that does not implement AppliesToRequest', function () {
    Event::fake([ThreatCheckingEvent::class]);

    app(ThreatBlocker::class)->addDetector(new class implements Detector
    {
        public function id(): string
        {
            return 'custom';
        }

        public function register(Application $app, array $options): void {}

        public function check(Request $request): void
        {
            throw new ThreatDetectedException($this->id(), 'Custom threat.');
        }
    });

    get('/test')->assertDontSee('ok');

    Event::assertDispatched(ThreatCheckingEvent::class, fn (ThreatCheckingEvent $event) => $event->detectors === ['custom']);
});

it('does not dispatch the checking event when no detector applies', function () {
    Event::fake([ThreatCheckingEvent::class]);

    get('/test')->assertSee('ok');

    Event::assertNotDispatched(ThreatCheckingEvent::class);
});

it('allow request from whitelist', function () {
    config()->set('threat-blocker.detectors.Keepsuit\ThreatBlocker\Detectors\AbuseIpDetector.whitelist', [
        '1.0.170.118',
    ]);

    withServerVariables(['REMOTE_ADDR' => '1.0.170.118'])
        ->get('/test')
        ->assertOk()
        ->assertSee('ok');
});

it('blocks form submissions with honeypot filled (not randomized)', function () {
    $nameField = config('honeypot.name_field_name');
    config()->set('honeypot.randomize_name_field_name', false);

    post('/test', [
        $nameField => 'My name',
        'other' => 'value',
    ])
        ->assertOk()
        ->assertDontSee('ok');
});

it('blocks form submissions with honeypot filled (randomized)', function () {
    $nameField = config('honeypot.name_field_name').'-'.Str::random();
    config()->set('honeypot.randomize_name_field_name', true);

    post('/test', [
        $nameField => 'My name',
        'other' => 'value',
    ])
        ->assertOk()
        ->assertDontSee('ok');
});

it('blocks form submissions too fast', function () {
    config()->set('honeypot.randomize_name_field_name', false);

    $nameField = config('honeypot.name_field_name');
    $validFromField = config('honeypot.valid_from_field_name');
    $validFrom = EncryptedTime::create(now()->addSecond());

    post('/test', [
        $validFromField => $validFrom,
        $nameField => 'My name',
        'other' => 'value',
    ])
        ->assertOk()
        ->assertDontSee('ok');
});

it('allows form submissions without honeypot filled', function () {
    config()->set('honeypot.honeypot_fields_required_for_all_forms', true);

    post('/test', [
        'other' => 'value',
    ])
        ->assertOk()
        ->assertSee('ok');
});

it('blocks form submissions without honeypot fields in strict mode', function () {
    config()->set('threat-blocker.detectors.'.FormHoneypotDetector::class.'.strict', true);
    config()->set('honeypot.enabled', false);

    post('/test', [
        'other' => 'value',
    ])
        ->assertOk()
        ->assertDontSee('ok');

    expect(config('honeypot.enabled'))->toBeFalse();
});

it('blocks form submissions without honeypot fields on strict endpoints', function () {
    config()->set('threat-blocker.detectors.'.FormHoneypotDetector::class.'.strict', ['/test']);

    post('/test', [
        'other' => 'value',
    ])
        ->assertOk()
        ->assertDontSee('ok');
});

it('allows form submissions without honeypot fields outside strict endpoints', function () {
    config()->set('threat-blocker.detectors.'.FormHoneypotDetector::class.'.strict', ['/contact']);

    post('/test', [
        'other' => 'value',
    ])
        ->assertOk()
        ->assertSee('ok');
});

it('blocks requests with a disposable email domain', function () {
    config()->set('threat-blocker.detectors', [
        EmailReputationDetector::class => [
            'source' => 'https://example.test/disposable-domains.txt',
            'check_mx' => true,
        ],
    ]);

    Http::fake([
        'https://example.test/disposable-domains.txt' => Http::response("blocked.example\n"),
    ]);

    post('/test', [
        'email' => 'user@blocked.example',
    ])
        ->assertOk()
        ->assertDontSee('ok');
});

it('blocks post requests from known bot user agents', function () {
    config()->set('threat-blocker.detectors', [
        BotSignatureDetector::class => [],
    ]);

    post('/test', [], [
        'User-Agent' => 'curl/8.10.1',
    ])
        ->assertOk()
        ->assertDontSee('ok');
});

it('blocks requests with an email domain without an MX record', function () {
    config()->set('threat-blocker.detectors', [
        EmailReputationDetector::class => [
            'source' => 'https://example.test/disposable-domains.txt',
            'check_mx' => true,
        ],
    ]);

    Http::fake([
        'https://example.test/disposable-domains.txt' => Http::response("known.example\n"),
    ]);

    app()->bind(DnsResolver::class, fn () => new class implements DnsResolver
    {
        public function acceptsMail(string $domain): ?bool
        {
            return false;
        }
    });

    post('/test', [
        'email' => 'user@missing-mx.example',
    ])
        ->assertOk()
        ->assertDontSee('ok');
});

it('logs invalid strict configuration and keeps the optional behavior', function () {
    Log::shouldReceive('error')
        ->once()
        ->withArgs(fn (string $message, array $context): bool => str_contains(
            $message,
            'the strict option must be a boolean or an array of URI patterns',
        ))
        ->andReturnNull();

    config()->set('threat-blocker.detectors.'.FormHoneypotDetector::class.'.strict', 'invalid');

    post('/test', [
        'other' => 'value',
    ])
        ->assertOk()
        ->assertSee('ok');
});
