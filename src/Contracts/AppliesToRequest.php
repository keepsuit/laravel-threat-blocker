<?php

namespace Keepsuit\ThreatBlocker\Contracts;

use Illuminate\Http\Request;

/**
 * A detector that inspects only some requests. The middleware skips it when `applies()` is false and does not count
 * the request as checked by it; a detector without this interface applies to every request.
 */
interface AppliesToRequest
{
    /**
     * Whether the detector inspects this request (method, required input), cheap and without side effects.
     */
    public function applies(Request $request): bool;
}
