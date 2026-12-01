# Laravel Threat Blocker

Blocks requests that look like threats (abusive IPs, bots, spam submissions) before they reach a Laravel application, and exposes the same checks for use outside a request.

## Language

**Threat**:
A request judged harmful by a **Detector**, which blocks it.
_Avoid_: attack, violation

**Detector**:
A request-bound check run by the middleware; it either lets the request through or reports a **Threat**.
_Avoid_: filter, guard, checker

**Source**:
A remote list (abusive IPs, disposable email domains) that is downloaded periodically and cached.
_Avoid_: feed, database, blocklist

**Spam classifier**:
Classifies a set of form fields with an AI provider into a **Spam verdict**, independent of any request.
_Avoid_: AI detector, spam filter

**Spam verdict**:
The **Spam classifier**'s outcome for one submission: its **Spam category** and the spam and phishing probabilities.
_Avoid_: result, score

**Spam category**:
One of legitimate, spam or phishing; a submission is legitimate unless the combined spam and phishing probability reaches the threshold.
_Avoid_: label, class

**Email rejection**:
Why an email address is not reputable: its domain is blacklisted, disposable, or does not accept mail.
_Avoid_: email error, bad email
