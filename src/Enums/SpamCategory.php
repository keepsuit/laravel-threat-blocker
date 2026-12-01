<?php

namespace Keepsuit\ThreatBlocker\Enums;

enum SpamCategory: string
{
    case Legitimate = 'legitimate';
    case Spam = 'spam';
    case Phishing = 'phishing';
}
