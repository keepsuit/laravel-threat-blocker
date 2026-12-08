<?php

namespace Keepsuit\ThreatBlocker\Detectors;

use Illuminate\Foundation\Application;
use Illuminate\Http\Request;
use Illuminate\Support\Arr;
use Keepsuit\ThreatBlocker\Checks\EmailReputation;
use Keepsuit\ThreatBlocker\Contracts\AppliesToRequest;
use Keepsuit\ThreatBlocker\Contracts\Detector;
use Keepsuit\ThreatBlocker\Contracts\SourceUpdatable;
use Keepsuit\ThreatBlocker\Enums\EmailRejection;
use Keepsuit\ThreatBlocker\Enums\HttpMethod;
use Keepsuit\ThreatBlocker\Exceptions\ThreatDetectedException;
use Keepsuit\ThreatBlocker\Support\InputFields;

class EmailReputationDetector implements AppliesToRequest, Detector, SourceUpdatable
{
    public const string LIST_CACHE_KEY = EmailReputation::LIST_CACHE_KEY;

    /**
     * @var HttpMethod[]
     */
    protected array $methods = HttpMethod::DEFAULT;

    /**
     * @var string[]
     */
    protected array $fields = ['email'];

    public function __construct(
        protected EmailReputation $emailReputation,
    ) {}

    public function id(): string
    {
        return 'email-reputation';
    }

    public function register(Application $app, array $options): void
    {
        $this->methods = HttpMethod::fromOptions($options, bodyOnly: true);
        $fields = $options['fields'] ?? ['email'];
        $this->fields = is_array($fields)
            ? array_values(array_filter($fields, is_string(...)))
            : [];
    }

    public function updateSource(): void
    {
        $this->emailReputation->updateSource();
    }

    public function applies(Request $request): bool
    {
        return HttpMethod::matches($this->methods, $request) && $this->emailCandidates($request) !== [];
    }

    public function check(Request $request): void
    {
        if (! HttpMethod::matches($this->methods, $request)) {
            return;
        }

        foreach ($this->emailCandidates($request) as $email) {
            $rejection = $this->emailReputation->check($email);

            if ($rejection === null) {
                continue;
            }

            throw new ThreatDetectedException(
                $this->id(),
                match ($rejection) {
                    EmailRejection::Blacklisted => 'Blacklisted email domain detected.',
                    EmailRejection::Disposable => 'Disposable email domain detected.',
                    EmailRejection::NoMx => 'Email domain does not accept mail.',
                },
                ['domain' => EmailReputation::domainOf($email), 'reason' => $rejection->value],
            );
        }
    }

    /**
     * @return string[]
     */
    protected function emailCandidates(Request $request): array
    {
        if ($this->fields === []) {
            return [];
        }

        $candidates = [];

        foreach (Arr::dot($request->all()) as $key => $value) {
            if (! is_string($value) || ! InputFields::matches($this->fields, $key)) {
                continue;
            }

            if (filter_var($value, FILTER_VALIDATE_EMAIL) !== false) {
                $candidates[] = $value;
            }
        }

        return array_values(array_unique($candidates));
    }
}
