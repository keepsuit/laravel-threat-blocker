<?php

namespace Keepsuit\ThreatBlocker\Spyglass;

use Carbon\CarbonInterface;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Str;
use Keepsuit\Spyglass\Dashboard\Widget;
use Keepsuit\Spyglass\Facades\Spyglass;
use Keepsuit\Spyglass\Modules\Module;
use Keepsuit\Spyglass\Status\Summary;
use Keepsuit\ThreatBlocker\Contracts\Detector;
use Keepsuit\ThreatBlocker\Contracts\ThreatResponder;
use Keepsuit\ThreatBlocker\Events\ThreatCheckingEvent;
use Keepsuit\ThreatBlocker\Events\ThreatDetectedEvent;
use Keepsuit\ThreatBlocker\ThreatBlocker;

/**
 * Requests checked and blocked by the threat blocker middleware, in the Spyglass shared tables: one entry per block
 * in `spyglass_entries` (detector id in `level`, client IP in `source_id`, detector context in `body`) and hourly
 * counters of checked requests in `spyglass_groups`, a total row and one per detector.
 *
 * @experimental
 */
class ThreatsModule extends Module
{
    protected const string ENTRIES = 'spyglass_entries';

    protected const string GROUPS = 'spyglass_groups';

    protected const string CHECKS = 'threats:checks';

    public static function name(): string
    {
        return 'threats';
    }

    public function boot(): void
    {
        Event::listen(ThreatCheckingEvent::class, function (ThreatCheckingEvent $event) {
            $now = Date::now('UTC');
            $hour = $now->copy()->startOfHour()->format('Y-m-d H:i:s.v');

            foreach ([null, ...array_map(self::detectorId(...), $event->detectors)] as $detector) {
                Spyglass::upsert(self::GROUPS, [
                    'kind' => self::CHECKS,
                    'signature' => sha1($hour.'|'.($detector ?? '*')),
                    'source_type' => '',
                    'source_hash' => '',
                ], values: [
                    'class' => $detector,
                    'first_seen_at' => $hour,
                ], increment: ['count' => 1], max: ['last_seen_at' => $now->format('Y-m-d H:i:s.v')]);
            }
        });

        Event::listen(ThreatDetectedEvent::class, function (ThreatDetectedEvent $event) {
            $request = $event->request;
            $route = $request->route();
            $detector = $event->exception->detectorId;
            $message = Str::chopStart($event->exception->getMessage(), "[{$detector}] ");
            $ip = $request->ip();

            Spyglass::insert(self::ENTRIES, [
                'kind' => self::name(),
                'signature' => sha1($detector.'|'.$message),
                'level' => self::detectorId($detector),
                'recorded_at' => Date::now('UTC')->format('Y-m-d H:i:s.v'),
                'message' => $message,
                'body' => $event->exception->context === [] ? null : json_encode($event->exception->context, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PARTIAL_OUTPUT_ON_ERROR),
                'source_type' => 'request',
                // The route URI, not the path: path parameters can hold tokens or personal data.
                'source' => $request->getMethod().' /'.ltrim(is_object($route) ? $route->uri() : '(unrouted)', '/'),
                'source_id' => $ip !== null && self::config('truncate_ip') ? self::truncateIp($ip) : $ip,
                'route' => is_object($route) && $route->getName() !== null ? Str::limit($route->getName(), 255, '') : null,
            ]);
        });
    }

    public function routes(): void
    {
        Route::get('/', [self::class, 'index']);
    }

    /**
     * @return array<string, mixed>
     */
    public function index(): array
    {
        $day = self::from(Date::now()->subDay());
        $week = self::from(Date::now()->subDays(7));
        $latest = self::entries()->orderByDesc('id')->simplePaginate(25);
        $blocked24h = self::entries()->where('recorded_at', '>=', $day)->count();
        $blocked7d = self::entries()->where('recorded_at', '>=', $week)->count();
        $checks24h = self::checks($day)->get('', 0);
        $checks7d = self::checks($week);

        return Widget::page('Threats', [
            Widget::metric('blocked_24h', 'Blocked in 24h', $blocked24h, detail: ['label' => 'Checked', 'value' => $checks24h]),
            Widget::metric('rate_24h', 'Block rate in 24h', self::rate($blocked24h, $checks24h)),
            Widget::metric('blocked_7d', 'Blocked in 7d', $blocked7d, detail: ['label' => 'Checked', 'value' => $checks7d->get('', 0)]),
            Widget::metric('rate_7d', 'Block rate in 7d', self::rate($blocked7d, $checks7d->get('', 0))),
            self::chart($day),
            Widget::table('detectors', 'Detectors in 7d', [
                Widget::field('detector', 'Detector', 'tag'),
                Widget::field('checked', 'Checked', 'number'),
                Widget::field('blocked', 'Blocked', 'number'),
                Widget::field('rate', 'Block rate'),
            ], self::detectors($week, $checks7d), empty: 'No checked requests.', note: 'Checked counts the requests a detector applies to: after a block, the detectors after it do not run.'),
            Widget::table('reasons', 'Reasons', [
                Widget::field('detector', 'Detector', 'tag'),
                Widget::field('message', 'Message'),
                Widget::field('count', 'Blocked', 'number'),
                Widget::field('last_blocked_at', 'Last blocked', 'datetime'),
            ], self::reasons(), empty: 'No blocked requests.'),
            Widget::table('ips', 'Top IPs', [
                Widget::field('ip', 'IP', 'code'),
                Widget::field('count', 'Blocked', 'number'),
                Widget::field('last_blocked_at', 'Last blocked', 'datetime'),
            ], self::top('source_id', 'ip'), width: 'half'),
            Widget::table('sources', 'Top routes', [
                Widget::field('source', 'Route', 'code'),
                Widget::field('count', 'Blocked', 'number'),
                Widget::field('last_blocked_at', 'Last blocked', 'datetime'),
            ], self::top('source', 'source'), width: 'half'),
            Widget::table('latest', 'Latest blocks', [
                Widget::field('recorded_at', 'Blocked at', 'datetime'),
                Widget::field('level', 'Detector', 'tag'),
                Widget::field('message', 'Message'),
                Widget::field('source', 'Route', 'code'),
                Widget::field('source_id', 'IP', 'code'),
            ], array_map(fn (object $row) => (array) $row, $latest->items()), $latest, expand: [
                Widget::field('body', 'Detector context', 'json'),
                Widget::field('scope', 'Scope'),
            ]),
            Widget::details('setup', 'Setup', [
                Widget::field('enabled', 'Enabled', 'boolean'),
                Widget::field('responder', 'Responder', 'code'),
                Widget::field('detectors', 'Active detectors'),
            ], [
                'enabled' => app(ThreatBlocker::class)->enabled(),
                'responder' => app(ThreatResponder::class)::class,
                'detectors' => implode(', ', array_map(fn (Detector $detector) => $detector->id(), app(ThreatBlocker::class)->allDetectors())) ?: null,
            ]),
        ]);
    }

    public function overview(): array
    {
        $day = self::from(Date::now()->subDay());

        return ['metrics' => [
            Widget::metric(
                'blocked_24h',
                'Blocked requests (24h)',
                self::entries()->where('recorded_at', '>=', $day)->count(),
                link: self::name(),
                detail: ['label' => 'Checked', 'value' => self::checks($day)->get('', 0)],
            ),
        ]];
    }

    public function status(CarbonInterface $since): ?Summary
    {
        $count = self::entries()->where('recorded_at', '>=', self::utc($since))->count();
        $reasons = self::reasons($since, Summary::LISTED + 1);

        return new Summary(
            "{$count} blocked requests",
            $count,
            hasMore: count($reasons) > Summary::LISTED,
            items: array_map(fn (array $reason) => [
                ...$reason,
                'last_blocked_at' => Date::parse($reason['last_blocked_at'], 'UTC')->toIso8601ZuluString(),
            ], $reasons),
        );
    }

    public function prunable(): array
    {
        return [
            self::ENTRIES => ['column' => 'recorded_at', 'retention' => 'entries', 'kind' => self::name()],
            self::GROUPS => ['column' => 'last_seen_at', 'retention' => 'entries', 'kind' => self::CHECKS],
        ];
    }

    /**
     * The network of an IP: /24 for IPv4, /48 for IPv6.
     */
    public static function truncateIp(string $ip): string
    {
        $packed = @inet_pton($ip);

        if ($packed === false) {
            return $ip;
        }

        $keep = strlen($packed) === 4 ? 3 : 6;

        return (string) inet_ntop(substr($packed, 0, $keep).str_repeat("\0", strlen($packed) - $keep));
    }

    /**
     * Checked and blocked requests per hour, every hour present.
     *
     * @return array<string, mixed>
     */
    protected static function chart(string $from): array
    {
        $blocked = [];

        // ponytail: hours counted in PHP over the rows of the window, SQL grouping per driver if volume grows.
        foreach (self::entries()->where('recorded_at', '>=', $from)->pluck('recorded_at') as $recordedAt) {
            $hour = substr((string) $recordedAt, 0, 13).':00:00';
            $blocked[$hour] = ($blocked[$hour] ?? 0) + 1;
        }

        $checked = self::counters($from)->whereNull('class')
            ->pluck('count', 'first_seen_at')
            ->mapWithKeys(fn ($count, $hour) => [substr((string) $hour, 0, 19) => (int) $count]);

        $points = [];

        for ($hour = Date::parse($from, 'UTC'); $hour <= Date::now('UTC'); $hour->addHour()) {
            $key = $hour->format('Y-m-d H:00:00');
            $points[] = [
                '_hour' => $key,
                'allowed' => max(0, ($checked[$key] ?? 0) - ($blocked[$key] ?? 0)),
                'blocked' => $blocked[$key] ?? 0,
            ];
        }

        return Widget::series('requests', 'Checked requests per hour', '_hour', [
            ['key' => 'allowed', 'label' => 'Allowed'],
            ['key' => 'blocked', 'label' => 'Blocked', 'tone' => 'error'],
        ], $points, style: 'bars', step: 3600);
    }

    /**
     * @param  Collection<string, int>  $checks
     * @return array<int, array<string, mixed>>
     */
    protected static function detectors(string $from, Collection $checks): array
    {
        $blocked = self::entries()->where('recorded_at', '>=', $from)
            ->selectRaw('level, count(*) as count')
            ->groupBy('level')
            ->pluck('count', 'level');

        $ids = $checks->keys()->merge($blocked->keys())->reject(fn ($id) => $id === '')->unique()->sort()->values();

        return $ids->map(fn (string $id) => [
            'detector' => $id,
            'checked' => $checks->get($id, 0),
            'blocked' => (int) $blocked->get($id, 0),
            'rate' => self::rate((int) $blocked->get($id, 0), $checks->get($id, 0)),
        ])->values()->all();
    }

    /**
     * Checked requests since `$from` by detector id, `''` for the total.
     *
     * @return Collection<string, int>
     */
    protected static function checks(string $from): Collection
    {
        return self::counters($from)
            ->selectRaw("coalesce(class, '') as detector, sum(count) as total")
            ->groupBy('class')
            ->pluck('total', 'detector')
            ->map(fn ($total) => (int) $total);
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    protected static function reasons(?CarbonInterface $since = null, int $limit = 20): array
    {
        return self::entries()
            ->when($since, fn (Builder $query, CarbonInterface $since) => $query->where('recorded_at', '>=', self::utc($since)))
            ->selectRaw('level as detector, message, count(*) as count, max(recorded_at) as last_blocked_at')
            ->groupBy('signature', 'level', 'message')
            ->orderByDesc('count')
            ->limit($limit)
            ->get()
            ->map(fn (object $row) => (array) $row)
            ->values()
            ->all();
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    protected static function top(string $column, string $as): array
    {
        return self::entries()
            ->whereNotNull($column)
            ->select("{$column} as {$as}")
            ->selectRaw('count(*) as count, max(recorded_at) as last_blocked_at')
            ->groupBy($column)
            ->orderByDesc('count')
            ->limit(10)
            ->get()
            ->map(fn (object $row) => (array) $row)
            ->values()
            ->all();
    }

    /**
     * `level` holds 16 characters: the counters use the same id so that both sides of a rate match.
     */
    protected static function detectorId(string $id): string
    {
        return Str::limit($id, 16, '');
    }

    protected static function rate(int $blocked, int $checked): ?string
    {
        return $checked === 0 ? null : round($blocked / $checked * 100, 1).'%';
    }

    protected static function entries(): Builder
    {
        return DB::connection(Spyglass::connectionName())->table(self::ENTRIES)->where('kind', self::name());
    }

    protected static function counters(string $from): Builder
    {
        return DB::connection(Spyglass::connectionName())->table(self::GROUPS)
            ->where('kind', self::CHECKS)
            ->where('first_seen_at', '>=', $from);
    }

    /**
     * Start of a window, on the hour so that blocks and hourly counters cover the same span.
     */
    protected static function from(CarbonInterface $date): string
    {
        return self::utc($date->copy()->utc()->startOfHour());
    }

    protected static function utc(CarbonInterface $date): string
    {
        return $date->copy()->utc()->format('Y-m-d H:i:s.v');
    }
}
