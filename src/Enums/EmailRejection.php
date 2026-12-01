<?php

namespace Keepsuit\ThreatBlocker\Enums;

enum EmailRejection: string
{
    case Blacklisted = 'blacklisted';
    case Disposable = 'disposable';
    case NoMx = 'no_mx';
}
