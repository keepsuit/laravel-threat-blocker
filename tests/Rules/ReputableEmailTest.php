<?php

use Illuminate\Support\Facades\Validator;
use Keepsuit\ThreatBlocker\Checks\EmailReputation;
use Keepsuit\ThreatBlocker\Contracts\DnsResolver;
use Keepsuit\ThreatBlocker\Detectors\EmailReputationDetector;
use Keepsuit\ThreatBlocker\Rules\ReputableEmail;
use Keepsuit\ThreatBlocker\ThreatBlocker;

beforeEach(function () {
    config()->set('threat-blocker.detectors', [
        EmailReputationDetector::class => [
            'source' => 'https://example.test/disposable-domains.txt',
            'blacklist' => ['blocked.example'],
        ],
    ]);

    Http::fake(['https://example.test/disposable-domains.txt' => Http::response("disposable.example\n")]);

    app()->bind(DnsResolver::class, fn () => new class implements DnsResolver
    {
        public function acceptsMail(string $domain): ?bool
        {
            return $domain !== 'no-mail.example';
        }
    });
});

function reputableEmailErrors(mixed $email): array
{
    return Validator::make(['email' => $email], ['email' => [new ReputableEmail]])->errors()->get('email');
}

test('passes a reputable email', function () {
    expect(reputableEmailErrors('user@company.example'))->toBe([]);
});

test('ignores values that are not strings', function () {
    expect(reputableEmailErrors(['user@blocked.example']))->toBe([]);
});

test('fails with a message for each rejection', function (string $email, string $message) {
    expect(reputableEmailErrors($email))->toBe([$message]);
})->with([
    'blacklisted' => ['user@blocked.example', 'The email domain is not allowed.'],
    'disposable' => ['user@disposable.example', 'The email must not use a disposable email address.'],
    'no mx' => ['user@no-mail.example', 'The email domain cannot receive email.'],
]);

test('translates the message', function () {
    app()->setLocale('it');

    expect(reputableEmailErrors('user@disposable.example'))
        ->toBe(['Il campo email non può essere un indirizzo email temporaneo.']);
});

test('shares the email reputation instance with the detector', function () {
    $detector = app(ThreatBlocker::class)->getDetector(EmailReputationDetector::class);

    expect(invade($detector)->emailReputation)->toBe(app(EmailReputation::class));
});

test('every locale defines the same keys', function () {
    $keys = array_keys(require __DIR__.'/../../resources/lang/en/validation.php');

    foreach (['it', 'es', 'fr', 'de'] as $locale) {
        expect(array_keys(require __DIR__."/../../resources/lang/{$locale}/validation.php"))->toBe($keys);
    }
});
