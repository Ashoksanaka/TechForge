# Gemini availability characterization

Provider telemetry only. Not threat-quality evaluation and not a CONTROL vs TROPIC comparison.

schema=gemini_availability_eval_v1 status=stopped_persistent_429 model=gemini-3.5-flash provider_status=rate_limited recommendation=provider_still_unstable winner=False
total_requests=4 successful=0 availability_rate=0.0 http={'429': 4}
error_classes={'rate_limited': 4} latency_ms median/min/max=None/None/None

## Cold start

timestamp=2026-09-19T01:13:28.993774+00:00 http=429 elapsed_ms=1414 success=False error_class=rate_limited skipped=False

## Interval matrix

- 0.0s: requests=3 successes=0 429=3 503=0 other=0 success_rate=0.0 latency_ms median/min/max=None/None/None
- 5.0s: requests=0 successes=0 429=0 503=0 other=0 success_rate=None latency_ms median/min/max=None/None/None
- 10.0s: requests=0 successes=0 429=0 503=0 other=0 success_rate=None latency_ms median/min/max=None/None/None
- 20.0s: requests=0 successes=0 429=0 503=0 other=0 success_rate=None latency_ms median/min/max=None/None/None
- 30.0s: requests=0 successes=0 429=0 503=0 other=0 success_rate=None latency_ms median/min/max=None/None/None

## Historical live-pilot telemetry (not merged)

Task 1.70: 18 requests http={'200': 17, '503': 1}
Task 1.75: 18 requests http={'200': 3, '429': 15}

## Decision

provider_status=rate_limited
recommendation=provider_still_unstable
Do not launch another live quality experiment from this module.

## Notes

- This is provider telemetry, not threat-quality evaluation.
- 429 is rate limiting, not a model false negative.
- 503 is unavailability, not a model false positive.
- Historical 1.70/1.75 HTTP counts are not statistically merged with this matrix.
- Every executed request returned 429; this matrix cannot separate pacing from account/provider availability.
