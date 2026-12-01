<?php

namespace Keepsuit\ThreatBlocker\Checks;

use Keepsuit\ThreatBlocker\Enums\SpamCategory;

final readonly class SpamVerdict
{
    public SpamCategory $category;

    /**
     * Combined spam and phishing probability.
     */
    public float $score;

    public function __construct(
        public float $spam,
        public float $phishing,
        float $threshold,
    ) {
        $this->score = $spam + $phishing;
        $this->category = match (true) {
            $this->score < $threshold => SpamCategory::Legitimate,
            $phishing > $spam => SpamCategory::Phishing,
            default => SpamCategory::Spam,
        };
    }

    public function isThreat(): bool
    {
        return $this->category !== SpamCategory::Legitimate;
    }
}
