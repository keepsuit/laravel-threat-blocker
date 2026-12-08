<?php

namespace Keepsuit\ThreatBlocker\Events;

use Illuminate\Http\Request;

/**
 * A request is about to be checked by the detectors that apply to it. Not dispatched when none applies.
 */
class ThreatCheckingEvent
{
    /**
     * @param  list<string>  $detectors  ids of the detectors that apply, in the order they run
     */
    public function __construct(
        public Request $request,
        public array $detectors,
    ) {}
}
