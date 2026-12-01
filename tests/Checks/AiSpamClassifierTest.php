<?php

use Keepsuit\ThreatBlocker\Checks\AiSpamClassifier;
use Keepsuit\ThreatBlocker\Detectors\AiSpamDetector;
use Keepsuit\ThreatBlocker\Enums\SpamCategory;
use Laravel\Ai\Classification;
use Laravel\Ai\Exceptions\ProviderOverloadedException;
use Laravel\Ai\Prompts\ClassificationPrompt;
use Laravel\Ai\Responses\ClassificationResponse;
use Laravel\Ai\Responses\Data\ChoiceAnswer;
use Laravel\Ai\Responses\Data\Meta;
use Laravel\Ai\Responses\Data\TextUsage;

function fakeSpamProbabilities(float $spam, float $phishing): void
{
    $probabilities = ['legitimate' => 1 - $spam - $phishing, 'spam' => $spam, 'phishing' => $phishing];

    Classification::fake([
        ['category' => new ChoiceAnswer(array_search(max($probabilities), $probabilities), $probabilities)],
    ])->preventStrayClassifications();
}

test('classifies into a spam verdict', function (float $spam, float $phishing, SpamCategory $category, bool $threat) {
    fakeSpamProbabilities($spam, $phishing);

    $verdict = (new AiSpamClassifier(threshold: 0.8))->classify(['message' => 'Hello']);

    expect($verdict->category)->toBe($category)
        ->and($verdict->isThreat())->toBe($threat)
        ->and($verdict->spam)->toBe($spam)
        ->and($verdict->phishing)->toBe($phishing)
        ->and($verdict->score)->toBe($spam + $phishing);
})->with([
    'spam' => [0.9, 0.0, SpamCategory::Spam, true],
    'phishing more likely than spam' => [0.3, 0.6, SpamCategory::Phishing, true],
    'split evenly at the threshold' => [0.4, 0.4, SpamCategory::Spam, true],
    'below the threshold' => [0.5, 0.2, SpamCategory::Legitimate, false],
]);

test('sends flattened fields without sensitive or honeypot keys', function () {
    config()->set('honeypot.valid_from_field_name', 'form_timestamp');
    fakeSpamProbabilities(0.0, 0.0);

    (new AiSpamClassifier)->classify([
        '_token' => 'csrf',
        'Password' => 'secret',
        'form_timestamp' => 'encrypted',
        'tags' => [],
        'contact' => ['message' => ' Hello ', 'client_secret' => 'secret'],
    ]);

    Classification::assertClassified(fn (ClassificationPrompt $prompt) => $prompt->state === ['contact.message' => 'Hello']);
});

test('truncates the fields to the maximum length', function () {
    fakeSpamProbabilities(0.0, 0.0);

    (new AiSpamClassifier(maxLength: 8))->classify(['name' => 'Mario', 'message' => 'Hello there', 'other' => 'x']);

    Classification::assertClassified(fn (ClassificationPrompt $prompt) => $prompt->state === ['name' => 'Mario', 'message' => 'Hel']);
});

test('does not call the provider when nothing is left to classify', function () {
    fakeSpamProbabilities(0.9, 0.0);

    $verdict = (new AiSpamClassifier)->classify(['_token' => 'csrf', 'message' => '  ']);

    expect($verdict->category)->toBe(SpamCategory::Legitimate)
        ->and($verdict->score)->toBe(0.0)
        ->and($verdict->response)->toBeNull();
    Classification::assertNothingClassified();
});

test('never flags an empty submission, even with a zero threshold', function () {
    fakeSpamProbabilities(0.9, 0.0);

    expect((new AiSpamClassifier(threshold: 0.0))->classify([])->isThreat())->toBeFalse();
});

test('appends the instructions given for one call', function () {
    fakeSpamProbabilities(0.0, 0.0);

    (new AiSpamClassifier)->classify(['message' => 'Hello'], 'Messages are written in Italian.');

    Classification::assertClassified(fn (ClassificationPrompt $prompt) => $prompt->questions['category']->instructions
        === AiSpamClassifier::DEFAULT_INSTRUCTIONS."\n\nMessages are written in Italian.");
});

test('fails over to the next provider and reports the response that answered', function () {
    Classification::fake(fn (ClassificationPrompt $prompt) => $prompt->provider->name() === 'openrouter'
        ? throw ProviderOverloadedException::forProvider('openrouter')
        : new ClassificationResponse(
            ['category' => new ChoiceAnswer('spam', ['legitimate' => 0.1, 'spam' => 0.9, 'phishing' => 0.0])],
            new TextUsage(inputTokens: 120, outputTokens: 1),
            new Meta('typesafe', 'second-model'),
        ));

    $verdict = (new AiSpamClassifier(provider: ['openrouter' => 'vendor/first-model', 'typesafe' => 'second-model']))
        ->classify(['message' => 'Hello']);

    expect($verdict->category)->toBe(SpamCategory::Spam)
        ->and($verdict->response?->meta->provider)->toBe('typesafe')
        ->and($verdict->response?->meta->model)->toBe('second-model')
        ->and($verdict->response?->usage->inputTokens)->toBe(120)
        ->and($verdict->response?->usage->outputTokens)->toBe(1);
    Classification::assertClassified(fn (ClassificationPrompt $prompt) => $prompt->provider->name() === 'typesafe'
        && $prompt->model === 'second-model');
});

test('never sends sensitive fields, nested under a list either', function () {
    fakeSpamProbabilities(0.0, 0.0);

    (new AiSpamClassifier)->classify([
        'api_tokens' => ['dummy-value'],
        'passwords' => ['old' => 'secret'],
        'message' => 'Hello',
    ]);

    Classification::assertClassified(fn (ClassificationPrompt $prompt) => $prompt->state === ['message' => 'Hello']);
});

test('requests zero data retention from an openrouter provider configured under another name', function () {
    config()->set('ai.providers.private-router', ['driver' => 'openrouter', 'key' => 'test-key']);
    fakeSpamProbabilities(0.0, 0.0);

    (new AiSpamClassifier(provider: 'private-router', model: 'vendor/model', zdr: true))->classify(['message' => 'Hello']);

    Classification::assertClassified(fn (ClassificationPrompt $prompt) => $prompt->providerOptions === ['provider' => ['zdr' => true]]);
});

test('throws when the classification fails', function () {
    Classification::fake(fn () => throw new RuntimeException('Provider down'))->preventStrayClassifications();

    expect(fn () => (new AiSpamClassifier)->classify(['message' => 'Hello']))
        ->toThrow(RuntimeException::class, 'Provider down');
});

test('resolves from the package config even when the detector is disabled', function () {
    config()->set('threat-blocker.detectors', [
        AiSpamDetector::class => [
            'enabled' => false,
            'provider' => 'typesafe',
            'model' => 'custom-model',
            'threshold' => 0.5,
            'zdr' => true,
        ],
    ]);
    fakeSpamProbabilities(0.3, 0.3);

    $verdict = app(AiSpamClassifier::class)->classify(['message' => 'Hello']);

    expect($verdict->isThreat())->toBeTrue();
    Classification::assertClassified(fn (ClassificationPrompt $prompt) => $prompt->provider->name() === 'typesafe'
        && $prompt->model === 'custom-model');
});
