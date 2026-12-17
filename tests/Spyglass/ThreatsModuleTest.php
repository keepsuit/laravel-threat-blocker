<?php

use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Context;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\Route;
use Keepsuit\Spyglass\Facades\Spyglass;
use Keepsuit\Spyglass\SpyglassServiceProvider;
use Keepsuit\ThreatBlocker\Contracts\StorageDriver;
use Keepsuit\ThreatBlocker\Detectors\AbuseIpDetector;
use Keepsuit\ThreatBlocker\Middleware\ProtectAgainstThreats;
use Keepsuit\ThreatBlocker\Spyglass\ThreatsModule;
use Spatie\TestTime\TestTime;

use function Pest\Laravel\withServerVariables;

beforeEach(function () {
    // Registered here only, after the threat blocker provider has registered its module.
    $this->app->register(SpyglassServiceProvider::class);
    (include __DIR__.'/../../vendor/keepsuit/laravel-spyglass/database/migrations/create_spyglass_tables.php')->up();
    // The shipped modules need application tables this package does not have, such as the failed jobs.
    config(['spyglass.modules' => [ThreatsModule::class => config('spyglass.modules.'.ThreatsModule::class)]]);
    Gate::define('viewSpyglass', fn ($user = null) => true);

    TestTime::freeze('Y-m-d H:i:s', '2025-01-01 10:30:00');

    app(StorageDriver::class)->set(AbuseIpDetector::LIST_CACHE_KEY, [
        'items' => [ip2long('1.0.170.118') => true],
        'updated_at' => now()->timestamp,
    ]);

    Route::post('test', fn () => 'ok')->middleware(ProtectAgainstThreats::class);
});

function sendRequests(): void
{
    withServerVariables(['REMOTE_ADDR' => '1.0.170.118'])->post('/test')->assertDontSee('ok');
    withServerVariables(['REMOTE_ADDR' => '10.0.0.1'])->post('/test', ['name' => 'Someone'], ['Accept-Language' => 'it'])->assertSee('ok');
}

it('registers itself when Spyglass is installed', function () {
    expect(config('spyglass.modules.'.ThreatsModule::class))->toBe(['enabled' => true, 'retention' => ['entries' => 7], 'truncate_ip' => false, 'counters_by_scope' => false]);
});

it('records blocked requests and hourly counters of checked requests', function () {
    sendRequests();

    expect(DB::table('spyglass_entries')->where('kind', 'threats')->get(['tag', 'message', 'source', 'source_id'])->map(fn ($row) => (array) $row)->all())
        ->toBe([['tag' => 'abuse-ip', 'message' => 'AbuseIP database match detected.', 'source' => 'POST /test', 'source_id' => '1.0.170.118']])
        ->and(DB::table('spyglass_buckets')->where('kind', 'threats:checks')->orderBy('tag')->get(['bucket', 'scope', 'tag', 'count'])->map(fn ($row) => (array) $row)->all())
        ->toBe([
            ['bucket' => '2025-01-01 10:00:00', 'scope' => '', 'tag' => '', 'count' => 2],
            ['bucket' => '2025-01-01 10:00:00', 'scope' => '', 'tag' => 'abuse-ip', 'count' => 2],
            ['bucket' => '2025-01-01 10:00:00', 'scope' => '', 'tag' => 'bot-signature', 'count' => 2],
            ['bucket' => '2025-01-01 10:00:00', 'scope' => '', 'tag' => 'form-honeypot', 'count' => 2],
        ]);
});

it('keeps the counters per scope only when configured', function (bool $byScope, int $rows) {
    config(['spyglass.context' => ['tenant'], 'spyglass.modules.'.ThreatsModule::class.'.counters_by_scope' => $byScope]);
    Spyglass::resolveScopeUsing(fn (array $context) => $context['tenant'] ?? null);
    Context::add('tenant', 'acme');

    sendRequests();

    expect(DB::table('spyglass_buckets')->where('kind', 'threats:checks')->where('scope', 'acme')->count())->toBe($rows)
        ->and(DB::table('spyglass_buckets')->where('kind', 'threats:checks')->where('scope', '')->where('tag', '')->value('count'))->toBe(2);
})->with([
    'off' => [false, 0],
    'on' => [true, 4],
]);

it('truncates the IP when configured', function () {
    config(['spyglass.modules.'.ThreatsModule::class.'.truncate_ip' => true]);

    sendRequests();

    expect(DB::table('spyglass_entries')->where('kind', 'threats')->value('source_id'))->toBe('1.0.170.0');
});

it('truncates IPv4 to /24 and IPv6 to /48', function () {
    expect(ThreatsModule::truncateIp('203.0.113.77'))->toBe('203.0.113.0')
        ->and(ThreatsModule::truncateIp('2001:db8:85a3:8d3:1319:8a2e:370:7348'))->toBe('2001:db8:85a3::')
        ->and(ThreatsModule::truncateIp('not an ip'))->toBe('not an ip');
});

it('serves its page with blocked and checked requests', function () {
    sendRequests();

    $widgets = collect($this->getJson('/spyglass/api/threats')->assertOk()->json('widgets'))->keyBy('key');

    expect($widgets['blocked'])->toMatchArray(['value' => 1, 'detail' => ['label' => 'Checked', 'value' => 2]])
        ->and($widgets['rate']['value'])->toBe('50%')
        ->and(collect($widgets['requests']['points'])->last())->toMatchArray(['allowed' => 1, 'blocked' => 1])
        ->and($widgets['detectors']['rows'][0])->toBe(['detector' => 'abuse-ip', 'checked' => 2, 'blocked' => 1, 'rate' => '50%']);
});

it('filters its page by range, detector and scope', function () {
    config(['spyglass.context' => ['tenant'], 'spyglass.modules.'.ThreatsModule::class.'.counters_by_scope' => true]);
    Spyglass::resolveScopeUsing(fn (array $context) => $context['tenant'] ?? null);
    Context::add('tenant', 'acme');
    sendRequests();
    Context::forget('tenant');
    withServerVariables(['REMOTE_ADDR' => '10.0.0.2'])->post('/test')->assertSee('ok');

    $widgets = fn (string $query) => collect($this->getJson('/spyglass/api/threats?'.$query)->assertOk()->json('widgets'))->keyBy('key');

    expect($widgets('range=7d')['blocked'])->toMatchArray(['value' => 1, 'detail' => ['label' => 'Checked', 'value' => 3]])
        ->and($widgets('scope=acme')['blocked'])->toMatchArray(['value' => 1, 'detail' => ['label' => 'Checked', 'value' => 2]])
        ->and($widgets('scope=other')['latest']['rows'])->toBe([])
        ->and($widgets('detector=bot-signature')['blocked'])->toMatchArray(['value' => 0, 'detail' => ['label' => 'Checked', 'value' => 3]])
        ->and($widgets('detector=bot-signature')['detectors']['rows'])->toHaveCount(1)
        ->and(collect($this->getJson('/spyglass/api/threats')->json('filters'))->pluck('key')->all())->toBe(['range', 'detector', 'scope']);

    $this->getJson('/spyglass/api/threats?range=1y')->assertUnprocessable();
});

it('ignores the scope where checked requests are counted, without counters per scope', function () {
    config(['spyglass.context' => ['tenant']]);
    Spyglass::resolveScopeUsing(fn (array $context) => $context['tenant'] ?? null);
    Context::add('tenant', 'acme');
    sendRequests();

    $widgets = collect($this->getJson('/spyglass/api/threats?scope=other')->assertOk()->json('widgets'))->keyBy('key');

    expect($widgets['blocked'])->toMatchArray(['value' => 1, 'filters' => ['range', 'detector']])
        ->and($widgets['latest'])->toMatchArray(['rows' => [], 'filters' => ['range', 'detector', 'scope']]);
});

it('appears in the overview and in spyglass:status', function () {
    sendRequests();

    expect(collect($this->getJson('/spyglass/api/overview')->json('widgets'))->firstWhere('key', 'blocked_24h'))
        ->toMatchArray(['value' => 1, 'link' => 'threats']);

    Artisan::call('spyglass:status', ['--json' => true]);

    expect(json_decode(Artisan::output(), true)['modules']['threats'])->toMatchArray([
        'summary' => '1 blocked requests',
        'count' => 1,
        'items' => [['detector' => 'abuse-ip', 'message' => 'AbuseIP database match detected.', 'count' => 1, 'last_blocked_at' => '2025-01-01T10:30:00Z']],
    ]);
});

it('is pruned with its retention', function () {
    sendRequests();
    TestTime::addDays(8);

    $this->artisan('spyglass:prune')->assertSuccessful();

    expect(DB::table('spyglass_entries')->where('kind', 'threats')->count())->toBe(0)
        ->and(DB::table('spyglass_buckets')->where('kind', 'threats:checks')->count())->toBe(0);
});
