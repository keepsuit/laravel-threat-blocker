# Changelog

All notable changes to `laravel-threat-blocker` will be documented in this file.

## 1.4.0 - 2026-12-17

When [Spyglass](https://github.com/keepsuit/laravel-spyglass) 1.0 is installed, the package adds a `threats` module to its dashboard. See [Spyglass](https://github.com/keepsuit/laravel-threat-blocker#spyglass).

- A page with blocked requests and block rate, checked and blocked requests per hour, a table per detector, the reasons, the top IPs and routes, the latest blocks with the detector context, and the setup.
- Filters by range (last 24 hours or 7 days), detector and scope.
- A metric on the Spyglass overview, a section in `spyglass:status` and pruning by `spyglass:prune`.
- It writes only to the Spyglass shared tables, so there is nothing to migrate: one entry per block, and hourly counters of the checked requests.

The module is enabled automatically. It is configured in its entry of `spyglass.modules`:

```php
\Keepsuit\ThreatBlocker\Spyglass\ThreatsModule::class => [
    'enabled' => true,
    'retention' => ['entries' => 7],
    // Store the client network (/24 for IPv4, /48 for IPv6) instead of the full IP.
    'truncate_ip' => false,
    // Also keep the counters per scope, next to the totals. Adds a row per active scope.
    'counters_by_scope' => false,
],
```
The checked requests and the block rate follow the scope filter only with `counters_by_scope`. The scope is resolved when `ProtectAgainstThreats` runs, so the Context keys it reads must be set by an earlier middleware.

The Spyglass custom module API is experimental, so this release supports Spyglass 1.0 only (`conflict` on `<1.0 || >=1.1`). An application on Spyglass 0.x must upgrade Spyglass before updating.

No configuration changes and no breaking changes for applications without Spyglass.

### What's Changed

* feat: Spyglass threats module by @cappuc in https://github.com/keepsuit/laravel-threat-blocker/pull/29

**Full Changelog**: https://github.com/keepsuit/laravel-threat-blocker/compare/1.3.0...1.4.0

## 1.3.0 - 2026-12-08

The middleware now dispatches `ThreatCheckingEvent` before running the detectors, with the `request` and the ids of the detectors that inspect it. Together with `ThreatDetectedEvent` it gives the number of checked and blocked requests per detector, e.g. for a block rate.

- New `Keepsuit\ThreatBlocker\Contracts\AppliesToRequest` contract: `applies(Request $request): bool`. The middleware skips a detector, and does not list it in the event, when `applies()` returns `false`. All built-in detectors implement it (HTTP method, plus the required input for `EmailReputationDetector` and `AiSpamDetector`).
- A detector without the interface still runs on every request. The event is not dispatched when no detector applies.

```php
Event::listen(function (ThreatCheckingEvent $event) {
    // $event->detectors: ['abuse-ip', 'bot-signature', 'form-honeypot', ...]
});

```
No configuration changes and no breaking changes.

### What's Changed

* feat: ThreatCheckingEvent and AppliesToRequest for detectors by @cappuc in https://github.com/keepsuit/laravel-threat-blocker/pull/30

**Full Changelog**: https://github.com/keepsuit/laravel-threat-blocker/compare/1.2.0...1.3.0

## 1.2.0 - 2026-12-01

The checks behind `AbuseIpDetector`, `EmailReputationDetector` and `AiSpamDetector` are now available outside the middleware, for example in a queued job or a validation rule. Resolved from the container they read the options of their detector, even when it is disabled. See [Standalone usage](https://github.com/keepsuit/laravel-threat-blocker#standalone-usage).

- `AbuseIpList::contains($ip)`: blacklist, whitelist and AbuseIPDB list.
- `EmailReputation::check($email)`: returns `null` or an `EmailRejection` (`Blacklisted`, `Disposable`, `NoMx`). The new `ReputableEmail` validation rule uses it, with messages in English, Italian, Spanish, French and German.
- `AiSpamClassifier::classify($fields, $instructions)`: returns a `SpamVerdict` (category, spam and phishing probabilities, score, the laravel/ai response with the provider, model and usage). It accepts its own provider, model or `provider => model` failover list, timeout, threshold and ZDR, and throws on failure instead of failing open.

```php
$request->validate([
    'email' => ['required', 'email', new ReputableEmail],
]);

$verdict = (new AiSpamClassifier(provider: ['openrouter' => 'perplexity/pplx-decider-flash-v1.3:free', 'typesafe' => null]))
    ->classify($submission->fields);


```
`AiSpamDetector` changes:

- A field is never sent to the provider when any segment of its name contains `token`, `password` or `secret` (e.g. `api_tokens.0`, previously sent).
- ZDR routing applies to every provider using the `openrouter` driver, also when configured under another name.

No configuration changes. Code that extends `AbuseIpDetector` or `EmailReputationDetector`, or builds them with `new`, must be updated: see the [upgrade guide](https://github.com/keepsuit/laravel-threat-blocker/blob/main/UPGRADE.md#upgrading-from-11x-to-120).

### What's Changed

* chore(ai-spam): retest OpenRouter models and include the $0.10 price tier by @cappuc in https://github.com/keepsuit/laravel-threat-blocker/pull/27
* feat: standalone AbuseIpList, EmailReputation and AiSpamClassifier checks by @cappuc in https://github.com/keepsuit/laravel-threat-blocker/pull/28

**Full Changelog**: https://github.com/keepsuit/laravel-threat-blocker/compare/1.1.0...1.2.0

## 1.1.0 - 2026-11-23

`AiSpamDetector` can now require zero data retention on OpenRouter: set `THREAT_BLOCKER_AI_SPAM_DETECTOR_ZDR=true` (default `false`) and requests are routed only to ZDR endpoints. A model without a ZDR endpoint returns an error and the request is allowed, so check the `ZDR` column of the [tested models table](https://github.com/keepsuit/laravel-threat-blocker#aispamdetector) before enabling it.

No breaking changes. If the config file is published, add the new key to the `AiSpamDetector` options:

```php
'zdr' => env('THREAT_BLOCKER_AI_SPAM_DETECTOR_ZDR', false),



```
### What's Changed

* chore(ai-spam): cap tested models below $0.10 and refresh OpenRouter list by @cappuc in https://github.com/keepsuit/laravel-threat-blocker/pull/24
* feat(ai-spam): opt-in ZDR routing for OpenRouter by @cappuc in https://github.com/keepsuit/laravel-threat-blocker/pull/26

**Full Changelog**: https://github.com/keepsuit/laravel-threat-blocker/compare/1.0.0...1.1.0

## 1.0.0 - 2026-11-17

First stable release. It contains breaking changes for custom `DnsResolver` implementations and for code referencing `UpdateAbuseIpCommand` or `ThreatBlocker::$enabled`: see the [upgrade guide](https://github.com/keepsuit/laravel-threat-blocker/blob/main/UPGRADE.md#upgrading-from-02x-to-100).

After upgrading, run `php artisan threat-blocker:update` on deploy: the cached lists use a new format and are fetched again.

### What's Changed

* fix(email-reputation): avoid MX check false positives by @cappuc in https://github.com/keepsuit/laravel-threat-blocker/pull/20
* fix(remote-list): single refresh and O(1) lookups for remote lists by @cappuc in https://github.com/keepsuit/laravel-threat-blocker/pull/21
* fix(ai-spam): never send token, password or secret fields to the provider by @cappuc in https://github.com/keepsuit/laravel-threat-blocker/pull/22
* chore: prepare 1.0 (command rename, metadata cleanup, upgrade guide) by @cappuc in https://github.com/keepsuit/laravel-threat-blocker/pull/23

**Full Changelog**: https://github.com/keepsuit/laravel-threat-blocker/compare/0.2.1...1.0.0

## 0.2.1 - 2026-10-02

### What's Changed

* docs: name the target version in the upgrade guide by @cappuc in https://github.com/keepsuit/laravel-threat-blocker/pull/18
* Improve AI spam classification and exclude configured honeypot timestamp by @cappuc in https://github.com/keepsuit/laravel-threat-blocker/pull/19

**Full Changelog**: https://github.com/keepsuit/laravel-threat-blocker/compare/0.2.0...0.2.1

## 0.2.0 - 2026-10-01

### What's Changed

* feat: add email reputation detector by @cappuc in https://github.com/keepsuit/laravel-threat-blocker/pull/13
* feat: add bot signature detector by @cappuc in https://github.com/keepsuit/laravel-threat-blocker/pull/14
* Drop Laravel 11 support by @cappuc in https://github.com/keepsuit/laravel-threat-blocker/pull/15
* Add AI spam detector by @cappuc in https://github.com/keepsuit/laravel-threat-blocker/pull/16
* Uniform detectors: configurable HTTP methods, richer ThreatDetectedException, optional logging by @cappuc in https://github.com/keepsuit/laravel-threat-blocker/pull/17

**Full Changelog**: https://github.com/keepsuit/laravel-threat-blocker/compare/0.1.3...0.2.0

## 0.1.3 - 2026-09-21

### What's Changed

* Bump actions/checkout from 6 to 7 by @dependabot\[bot\] in https://github.com/keepsuit/laravel-threat-blocker/pull/7
* Bump dependabot/fetch-metadata from 2.5.0 to 3.1.0 by @dependabot\[bot\] in https://github.com/keepsuit/laravel-threat-blocker/pull/6
* Enforce configurable strict honeypot requirements by @cappuc in https://github.com/keepsuit/laravel-threat-blocker/pull/9

**Full Changelog**: https://github.com/keepsuit/laravel-threat-blocker/compare/0.1.2...0.1.3

## 0.1.2 - 2026-03-18

### What's Changed

* Bump dependabot/fetch-metadata from 2.4.0 to 2.5.0 by @dependabot\[bot\] in https://github.com/keepsuit/laravel-threat-blocker/pull/2
* Bump ramsey/composer-install from 3 to 4 by @dependabot\[bot\] in https://github.com/keepsuit/laravel-threat-blocker/pull/3
* support laravel 13 by @cappuc in https://github.com/keepsuit/laravel-threat-blocker/pull/4

### New Contributors

* @cappuc made their first contribution in https://github.com/keepsuit/laravel-threat-blocker/pull/4

**Full Changelog**: https://github.com/keepsuit/laravel-threat-blocker/compare/0.1.1...0.1.2

## 0.1.1 - 2025-11-28

### What's Changed

* Improved abuseip source update performance
* changed default source to 60days
* auto update source if too old
* Bump actions/checkout from 5 to 6 by @dependabot\[bot\] in https://github.com/keepsuit/laravel-threat-blocker/pull/1

### New Contributors

* @dependabot\[bot\] made their first contribution in https://github.com/keepsuit/laravel-threat-blocker/pull/1

**Full Changelog**: https://github.com/keepsuit/laravel-threat-blocker/compare/0.1.0...0.1.1

## v0.1.0 - 2025-11-20

### First release

**Full Changelog**: https://github.com/keepsuit/laravel-threat-blocker/commits/0.1.0
