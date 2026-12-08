<?php

namespace Keepsuit\ThreatBlocker\Middleware;

use Illuminate\Http\Request;
use Keepsuit\ThreatBlocker\Contracts\AppliesToRequest;
use Keepsuit\ThreatBlocker\Contracts\Detector;
use Keepsuit\ThreatBlocker\Contracts\ThreatResponder;
use Keepsuit\ThreatBlocker\Events\ThreatCheckingEvent;
use Keepsuit\ThreatBlocker\Events\ThreatDetectedEvent;
use Keepsuit\ThreatBlocker\Exceptions\ThreatDetectedException;
use Keepsuit\ThreatBlocker\ThreatBlocker;

class ProtectAgainstThreats
{
    public function __construct(
        protected ThreatBlocker $threatBlocker,
        protected ThreatResponder $responder
    ) {}

    public function handle(Request $request, \Closure $next): mixed
    {
        if (! $this->threatBlocker->enabled()) {
            return $next($request);
        }

        $detectors = array_values(array_filter(
            $this->threatBlocker->allDetectors(),
            fn (Detector $detector) => ! $detector instanceof AppliesToRequest || $detector->applies($request),
        ));

        if ($detectors === []) {
            return $next($request);
        }

        event(new ThreatCheckingEvent(
            request: $request,
            detectors: array_map(fn (Detector $detector) => $detector->id(), $detectors),
        ));

        foreach ($detectors as $detector) {
            try {
                $detector->check($request);
            } catch (ThreatDetectedException $exception) {
                event(new ThreatDetectedEvent(request: $request, exception: $exception));

                return $this->responder->respond($request, $next);
            }
        }

        return $next($request);
    }
}
