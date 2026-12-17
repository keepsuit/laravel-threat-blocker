<?php

namespace Keepsuit\ThreatBlocker\Spyglass;

use Carbon\CarbonInterface;
use Illuminate\Database\Query\Builder;
use Illuminate\Http\Request;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\Date;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Str;
use Illuminate\Validation\Rule;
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
 * in `spyglass_entries` (detector id in `tag`, client IP in `source_id`, detector context in `body`) and hourly
 * counters of checked requests in `spyglass_buckets`, a total row (`tag` `''`) and one per detector, with `scope` `''`
 * for every scope and, with `counters_by_scope`, the same rows again per scope.
 *
 * @experimental
 */
class ThreatsModule extends Module
{
    protected const string ENTRIES = 'spyglass_entries';

    protected const string BUCKETS = 'spyglass_buckets';

    protected const string CHECKS = 'threats:checks';

    protected const array RANGES = ['24h' => 24, '7d' => 168];

    public static function name(): string
    {
        return 'threats';
    }

    public function boot(): void
    {
        Event::listen(ThreatCheckingEvent::class, function (ThreatCheckingEvent $event) {
            $hour = Spyglass::utc(Date::now('UTC')->startOfHour());
            $scope = self::config('counters_by_scope') ? Spyglass::captureContext()['scope'] : null;

            foreach (['', ...array_map(self::detectorId(...), $event->detectors)] as $detector) {
                // The unscoped row is the total of every scope, so unfiltered reads never sum scoped rows.
                foreach ($scope === null ? [''] : ['', $scope] as $rowScope) {
                    Spyglass::upsert(self::BUCKETS, [
                        'kind' => self::CHECKS,
                        'bucket' => $hour,
                        'scope' => $rowScope,
                        'tag' => $detector,
                        'subject' => '',
                    ], increment: ['count' => 1]);
                }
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
                'fingerprint' => sha1($detector.'|'.$message),
                'tag' => self::detectorId($detector),
                'recorded_at' => Spyglass::stamp(Date::now()),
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
    public function index(Request $request): array
    {
        $filters = array_filter($request->validate([
            'range' => ['sometimes', 'nullable', 'string', Rule::in(array_keys(self::RANGES))],
            'detector' => ['sometimes', 'nullable', 'string'],
            'scope' => ['sometimes', 'nullable', 'string'],
        ]), fn ($value) => $value !== null && $value !== '');
        $range = $filters['range'] ?? '24h';
        $from = self::from(self::RANGES[$range]);
        $detector = $filters['detector'] ?? null;
        $scope = $filters['scope'] ?? null;

        // Counters are kept per scope only when configured: otherwise what sets blocks against checks ignores the scope.
        $countScope = self::config('counters_by_scope') ? $scope : null;
        $countFilters = ['range', 'detector', ...(self::config('counters_by_scope') ? ['scope'] : [])];
        $entryFilters = ['range', 'detector', 'scope'];

        $checks = self::checks($from, $countScope);
        $checked = $detector === null ? $checks->get('', 0) : $checks->get($detector, 0);
        $blocked = self::entries($detector, $countScope)->where('recorded_at', '>=', Spyglass::stamp($from))->count();
        $latest = self::entries($detector, $scope)->where('recorded_at', '>=', Spyglass::stamp($from))->orderByDesc('id')->simplePaginate(25);

        return Widget::page('Threats', [
            Widget::metric('blocked', 'Blocked requests', $blocked, $countFilters, detail: ['label' => 'Checked', 'value' => $checked]),
            Widget::metric('rate', 'Block rate', self::rate($blocked, $checked), $countFilters),
            self::chart($from, $detector, $countScope, $countFilters),
            Widget::table('detectors', 'Detectors', [
                Widget::field('detector', 'Detector', 'tag'),
                Widget::field('checked', 'Checked', 'number'),
                Widget::field('blocked', 'Blocked', 'number'),
                Widget::field('rate', 'Block rate'),
            ], self::detectors($from, $checks, $detector, $countScope), filters: $countFilters, empty: 'No checked requests.', note: 'Checked counts the requests a detector applies to: after a block, the detectors after it do not run.'),
            Widget::table('reasons', 'Reasons', [
                Widget::field('detector', 'Detector', 'tag'),
                Widget::field('message', 'Message'),
                Widget::field('count', 'Blocked', 'number'),
                Widget::field('last_blocked_at', 'Last blocked', 'datetime'),
            ], self::reasons($from, $detector, $scope), filters: $entryFilters, empty: 'No blocked requests.'),
            Widget::table('ips', 'Top IPs', [
                Widget::field('ip', 'IP', 'code'),
                Widget::field('count', 'Blocked', 'number'),
                Widget::field('last_blocked_at', 'Last blocked', 'datetime'),
            ], self::top('source_id', 'ip', $from, $detector, $scope), filters: $entryFilters, width: 'half'),
            Widget::table('sources', 'Top routes', [
                Widget::field('source', 'Route', 'code'),
                Widget::field('count', 'Blocked', 'number'),
                Widget::field('last_blocked_at', 'Last blocked', 'datetime'),
            ], self::top('source', 'source', $from, $detector, $scope), filters: $entryFilters, width: 'half'),
            Widget::table('latest', 'Latest blocks', [
                Widget::field('recorded_at', 'Blocked at', 'datetime'),
                Widget::field('tag', 'Detector', 'tag'),
                Widget::field('message', 'Message'),
                Widget::field('source', 'Route', 'code'),
                Widget::field('source_id', 'IP', 'code'),
            ], array_map(fn (object $row) => (array) $row, $latest->items()), $latest, filters: $entryFilters, expand: [
                Widget::field('body', 'Detector context', 'json'),
                Widget::field('scope', 'Scope'),
            ]),
            // Configuration, not data: the filters cannot narrow it, they only drop the "Not filtered by" note.
            Widget::details('setup', 'Setup', [
                Widget::field('enabled', 'Enabled', 'boolean'),
                Widget::field('responder', 'Responder', 'code'),
                Widget::field('detectors', 'Active detectors'),
            ], [
                'enabled' => app(ThreatBlocker::class)->enabled(),
                'responder' => app(ThreatResponder::class)::class,
                'detectors' => implode(', ', array_map(fn (Detector $detector) => $detector->id(), app(ThreatBlocker::class)->allDetectors())) ?: null,
            ], filters: $entryFilters),
        ], [
            Widget::filter('range', 'Range', $range, ['24h' => 'Last 24 hours', '7d' => 'Last 7 days']),
            Widget::filter('detector', 'Detector', $detector, self::detectorOptions($detector)),
            Widget::filter('scope', 'Scope', $scope, suggestions: self::scopes()),
        ]);
    }

    public function overview(): array
    {
        $day = self::from(24);

        return ['metrics' => [
            Widget::metric(
                'blocked_24h',
                'Blocked requests (24h)',
                self::entries()->where('recorded_at', '>=', Spyglass::stamp($day))->count(),
                link: self::name(),
                detail: ['label' => 'Checked', 'value' => self::checks($day)->get('', 0)],
            ),
        ]];
    }

    public function status(CarbonInterface $since): ?Summary
    {
        $count = self::entries()->where('recorded_at', '>=', Spyglass::stamp($since))->count();
        $reasons = self::reasons($since, limit: Summary::LISTED + 1);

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
            self::BUCKETS => ['column' => 'bucket', 'retention' => 'entries', 'kind' => self::CHECKS],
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
     * @param  list<string>  $filters
     * @return array<string, mixed>
     */
    protected static function chart(CarbonInterface $from, ?string $detector, ?string $scope, array $filters): array
    {
        $blocked = [];

        // ponytail: hours counted in PHP over the rows of the window, SQL grouping per driver if volume grows.
        foreach (self::entries($detector, $scope)->where('recorded_at', '>=', Spyglass::stamp($from))->pluck('recorded_at') as $recordedAt) {
            $hour = substr((string) $recordedAt, 0, 13).':00:00';
            $blocked[$hour] = ($blocked[$hour] ?? 0) + 1;
        }

        $checked = self::counters($from, $scope)->where('tag', $detector ?? '')
            ->pluck('count', 'bucket')
            ->mapWithKeys(fn ($count, $hour) => [substr((string) $hour, 0, 19) => (int) $count]);

        $points = [];

        for ($hour = $from->copy(); $hour <= Date::now('UTC'); $hour = $hour->addHour()) {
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
        ], $points, $filters, style: 'bars', step: 3600);
    }

    /**
     * @param  Collection<string, int>  $checks
     * @return array<int, array<string, mixed>>
     */
    protected static function detectors(CarbonInterface $from, Collection $checks, ?string $detector, ?string $scope): array
    {
        $blocked = self::entries($detector, $scope)->where('recorded_at', '>=', Spyglass::stamp($from))
            ->selectRaw('tag, count(*) as count')
            ->groupBy('tag')
            ->pluck('count', 'tag');

        $ids = $checks->keys()->merge($blocked->keys())
            ->reject(fn ($id) => $id === '' || ($detector !== null && $id !== $detector))
            ->unique()->sort()->values();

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
    protected static function checks(CarbonInterface $from, ?string $scope = null): Collection
    {
        return self::counters($from, $scope)
            ->selectRaw('tag as detector, sum(count) as total')
            ->groupBy('tag')
            ->pluck('total', 'detector')
            ->map(fn ($total) => (int) $total);
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    protected static function reasons(CarbonInterface $since, ?string $detector = null, ?string $scope = null, int $limit = 20): array
    {
        return self::entries($detector, $scope)
            ->where('recorded_at', '>=', Spyglass::stamp($since))
            ->selectRaw('tag as detector, message, count(*) as count, max(recorded_at) as last_blocked_at')
            ->groupBy('fingerprint', 'tag', 'message')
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
    protected static function top(string $column, string $as, CarbonInterface $from, ?string $detector, ?string $scope): array
    {
        return self::entries($detector, $scope)
            ->where('recorded_at', '>=', Spyglass::stamp($from))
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
     * `tag` holds 64 characters in the entries: the counters use the same id so that both sides of a rate match.
     */
    protected static function detectorId(string $id): string
    {
        return Str::limit($id, 64, '');
    }

    protected static function rate(int $blocked, int $checked): ?string
    {
        return $checked === 0 ? null : round($blocked / $checked * 100, 1).'%';
    }

    /**
     * The detectors seen in the counters, and the one selected, which may not be.
     *
     * @return array<string, string>
     */
    protected static function detectorOptions(?string $selected): array
    {
        $ids = self::buckets()->where('tag', '!=', '')->distinct()->pluck('tag')
            ->push($selected)->filter()->unique()->sort()->values()->all();

        return array_combine($ids, $ids);
    }

    /**
     * @return array<string, string>
     */
    protected static function scopes(): array
    {
        $scopes = self::entries()->whereNotNull('scope')->distinct()->limit(100)->pluck('scope')
            ->merge(self::buckets()->where('scope', '!=', '')->distinct()->limit(100)->pluck('scope'))
            ->unique()->sort()->values()->all();

        return array_combine($scopes, $scopes);
    }

    protected static function entries(?string $detector = null, ?string $scope = null): Builder
    {
        return DB::connection(Spyglass::connectionName())->table(self::ENTRIES)
            ->where('kind', self::name())
            ->when($detector !== null, fn (Builder $query) => $query->where('tag', $detector))
            ->when($scope !== null, fn (Builder $query) => $query->where('scope', $scope));
    }

    protected static function buckets(): Builder
    {
        return DB::connection(Spyglass::connectionName())->table(self::BUCKETS)->where('kind', self::CHECKS);
    }

    /**
     * Counters since `$from` of one scope, or the totals of every scope.
     */
    protected static function counters(CarbonInterface $from, ?string $scope = null): Builder
    {
        // `bucket` has no milliseconds: a `.000` bound would leave out the first hour on SQLite.
        return self::buckets()->where('scope', $scope ?? '')->where('bucket', '>=', Spyglass::utc($from));
    }

    /**
     * Start of a window in UTC, on the hour so that blocks and hourly counters cover the same span.
     */
    protected static function from(int $hours): CarbonInterface
    {
        return Date::now('UTC')->subHours($hours)->startOfHour();
    }
}
