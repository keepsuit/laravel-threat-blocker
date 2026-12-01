<?php

namespace Keepsuit\ThreatBlocker\Rules;

use Closure;
use Illuminate\Contracts\Validation\ValidationRule;
use Keepsuit\ThreatBlocker\Checks\EmailReputation;

/**
 * Fails when the email domain is blacklisted, disposable or does not accept mail. Pair it with the `email` rule.
 */
class ReputableEmail implements ValidationRule
{
    public function validate(string $attribute, mixed $value, Closure $fail): void
    {
        if (! is_string($value)) {
            return;
        }

        $rejection = app(EmailReputation::class)->check($value);

        if ($rejection !== null) {
            $fail('threat-blocker::validation.'.$rejection->value)->translate();
        }
    }
}
