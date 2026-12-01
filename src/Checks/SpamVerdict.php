<?php

namespace Keepsuit\ThreatBlocker\Checks;

use Keepsuit\ThreatBlocker\Enums\SpamCategory;
use Laravel\Ai\Responses\ClassificationResponse;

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
        /**
         * The laravel/ai response, with the provider and model that answered and the usage. Null when nothing was classified.
         */
        public ?ClassificationResponse $response = null,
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
