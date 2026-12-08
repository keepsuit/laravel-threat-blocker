<?php

namespace Keepsuit\ThreatBlocker\Detectors;

use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Support\Arr;
use Illuminate\Support\Facades\Log;
use Keepsuit\ThreatBlocker\Checks\AiSpamClassifier;
use Keepsuit\ThreatBlocker\Contracts\AppliesToRequest;
use Keepsuit\ThreatBlocker\Contracts\Detector;
use Keepsuit\ThreatBlocker\Enums\HttpMethod;
use Keepsuit\ThreatBlocker\Exceptions\ThreatDetectedException;
use Keepsuit\ThreatBlocker\Support\InputFields;
use Laravel\Ai\Classification;
use Throwable;

class AiSpamDetector implements AppliesToRequest, Detector
{
    public const string DEFAULT_INSTRUCTIONS = AiSpamClassifier::DEFAULT_INSTRUCTIONS;

    /**
     * @var string[]
     */
    public const array EXCLUDED_FIELDS = AiSpamClassifier::EXCLUDED_FIELDS;

    /**
     * @var HttpMethod[]
     */
    protected array $methods = HttpMethod::DEFAULT;

    /**
     * @var string[]
     */
    protected array $fields = ['*'];

    /**
     * @var string[]
     */
    protected array $only = [];

    /**
     * @var array<string, string>
     */
    protected array $context = [];

    protected AiSpamClassifier $classifier;

    public function id(): string
    {
        return 'ai-spam';
    }

    public function register(Application $app, array $options): void
    {
        $this->methods = HttpMethod::fromOptions($options, bodyOnly: true);

        $fields = $options['fields'] ?? ['*'];
        $this->fields = is_array($fields)
            ? array_values(array_filter($fields, is_string(...)))
            : [];

        $only = $options['only'] ?? [];
        $this->only = is_array($only)
            ? array_values(array_filter($only, is_string(...)))
            : [];

        $context = $options['context'] ?? [];
        $this->context = is_array($context)
            ? array_filter($context, fn ($text, $pattern) => is_string($pattern) && is_string($text), ARRAY_FILTER_USE_BOTH)
            : [];

        $this->classifier = AiSpamClassifier::fromOptions($options);
    }

    public function applies(Request $request): bool
    {
        return HttpMethod::matches($this->methods, $request)
            && $this->fields !== []
            && ($this->only === [] || $this->matchingPattern($request, $this->only) !== null);
    }

    public function check(Request $request): void
    {
        if (! $this->applies($request)) {
            return;
        }

        if (! class_exists(Classification::class)) {
            Log::warning(
                'AiSpamDetector: laravel/ai is not installed; AI spam checks are being skipped.',
            );

            return;
        }

        $pattern = $this->matchingPattern($request, array_keys($this->context));

        try {
            $verdict = $this->classifier->classify(
                Arr::where(Arr::dot($request->input()), fn ($value, $key) => InputFields::matches($this->fields, (string) $key)),
                $pattern === null ? null : $this->context[$pattern],
            );
        } catch (Throwable $e) {
            Log::warning('AiSpamDetector: classification failed, request allowed.', [
                'exception' => $e::class,
                'message' => $e->getMessage(),
            ]);

            return;
        }

        if ($verdict->isThreat()) {
            throw new ThreatDetectedException(
                $this->id(),
                sprintf('Request flagged as %s.', $verdict->category->value),
                [
                    'category' => $verdict->category->value,
                    'score' => round($verdict->score, 2),
                    'spam' => round($verdict->spam, 2),
                    'phishing' => round($verdict->phishing, 2),
                ],
            );
        }
    }

    /**
     * @param  string[]  $patterns
     */
    protected function matchingPattern(Request $request, array $patterns): ?string
    {
        foreach ($patterns as $pattern) {
            if ($request->is(ltrim((string) $pattern, '/'))) {
                return (string) $pattern;
            }
        }

        return null;
    }
}
