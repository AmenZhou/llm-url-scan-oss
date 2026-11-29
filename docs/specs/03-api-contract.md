# 03 API contract

Request, answer, errors and caller duties of the LLM scan service.

## The one rule for callers
**Only `pass` lets an ad through.** Test `decision != "pass"`, never `decision == "hold"`. A caller that tests for `hold` would let a `could_not_scan` page through.

## Request
`POST /v1/scan` with `Authorization: Bearer <caller token>` and a JSON body with exactly one field:

```json
{"url": "https://example.com/"}
```

| ID | Requirement | Status |
|---|---|---|
| A-1 | The body has only `url`, a string, and is at most 4 KiB | Built |
| A-2 | The scheduler's token cannot call `/v1/scan`; only it can call `/internal/recheck6` | Built |
| A-3 | One token may send at most 30 scans in 60 seconds. Scans refused later (`paused`, `busy`) count; a 422 does not. A restart clears the count | Built |
| A-4 | `GET /healthz` and an authenticated `GET /v1/status` exist. Status gives spend, caps, open alarms, answers given, and the counters `log_rejected` and `store_errors`; any token may read it. API docs pages are off | Built |

## Answer
| Field | Meaning |
|---|---|
| `decision` | `pass`, `hold`, or `could_not_scan` (Built, `ac47714`) |
| `reason` | Reason code (spec 02) |
| `advisory` | Always `true` today: nothing acts on the answer |
| `readable`, `unreadable_reason` | Whether the page could be read; if not: `gone`, `site_blocked`, `proxy_refused` or `other` |
| `models_run` | Full model names that ran, in order; empty if none |
| `haiku`, `sonnet` | `state` (PASS, HOLD, CANNOT), `outcome` (PASS, HOLD, CAPTURE, FAILED, ERROR), `reason` (`verdict`, `refusal`, `parse_fail`, `quote_unmatched`, `cannot_tell`, `empty_page`, `max_tokens`, `pause_turn`, `pause_exhausted`, `api_error`, `policy_word_400`), `verdict`, `rules`, `brand_present`, `injection_text`. No quote, brand name or page text |
| `d1a` | `state` (PASS, HOLD, CANNOT, UNREAD); `routed_because`: `h_hold`, `h_cannot`, `h_failed`, `short_pass`, `shop_page` (only when shop routing is on; off by default), or null |
| `web_risk_d0` | `positive`, `negative`, `error` or `not_checked`; it does not change the decision. **`negative` does not mean safe** |
| `text_chars`, `short` | Text length after the cut at 7,000, and whether it is 1,000 or less; 0 and false when the page could not be read |
| `cost_usd`, `latency_ms` | Cost and time |
| `prompt_sha256`, `service_version` | What produced the answer |

| ID | Requirement | Status |
|---|---|---|
| A-5 | The answer has no id, address, host or page text | Built |
| A-6 | An error is `{"error": "<code>"}` and never repeats the input | Built |
| A-11 | For `could_not_scan` no model runs: `models_run` is empty, `haiku` and `sonnet` are null, the cost is 0, `d1a.state` is `UNREAD`. `readable` is false when the page could not be read, true when it was read but shows nothing (`page_*`) | Built (`ac47714`) |
| A-7 | An error is not a decision: no error answer carries one | Built |
| A-12 | The caller treats an error as neither `pass` nor `hold`: the ad waits and the caller tries again | Proposed |
| A-13 | The caller's own time limit is above 200 seconds | Proposed |

## Reason codes
`hold_sonnet_verdict` covers four cases: a phishing or suspicious verdict, a refusal, an answer that cannot be read, and a quote that is not on the page. `sonnet.reason` tells them apart.

| Answer | Codes |
|---|---|
| `pass` | `pass_haiku`, `pass_sonnet_confirmed_short`, `pass_sonnet_overrode_hold`, `pass_sonnet_resolved`, `pass_sonnet_confirmed_shop` (only when shop routing is on; off by default) |
| `hold` | `hold_sonnet_verdict`, `hold_sonnet_cannot_tell`, `hold_sonnet_failed`, `hold_injection_text` (A-8, Built `9bb6458`) |
| `could_not_scan` (Built, `ac47714`) | `unreadable_gone`, `unreadable_site_blocked`, `unreadable_proxy_refused`, `unreadable_other`, `page_empty`, `page_bot_wall`, `page_parked`, `page_error`, `page_download` (B-15) |

## Errors
| HTTP | Code | Caller does |
|---|---|---|
| 400 | `bad_request` | Fix the request |
| 401 | `unauthorised` | Fix the token |
| 413 | `too_large` | Shorten the request |
| 422 | `url_not_allowed` | The address is refused by the rules; do not retry |
| 429 | `rate_limited`, `busy` | Wait for `Retry-After` |
| 503 | `paused`, `spend_cap`, `capture_unavailable` | Try later; tell the owner. Before the merge (`ac47714`) a link that only downloads a file also gave `capture_unavailable`; fixed (B-15) |
| 504 | `deadline` | Try later (a scan has 200 seconds). Writes no scan line and queues no recheck |
| 500 | `internal` | Try later; tell the owner |

404 (`not_found`) and 405 (`method_not_allowed`) mean a wrong path or method.

## Before any caller enforces the answer
| ID | Requirement | Status |
|---|---|---|
| A-8 | The service turns a `pass` into a `hold` (reason `hold_injection_text`) when the **deciding model** reported `injection_text`: Haiku when Sonnet did not run, Sonnet when it ran. With tests | Built (`9bb6458`, the owner's merge of pull request #2, 2026-11-29); decided 2026-11-28 (the service does it, deciding model only; replaces the open parts of an earlier decision). The held answer has `d1a.state` `HOLD`; the `haiku` and `sonnet` blocks keep the models' own answers; the weekly report counts these holds as `d1a hold injection`. The `truncated` half of the earlier decision is **Open again**: `truncated` is set by the service when the text is cut at 7,000 characters, before any model runs, and long ordinary pages are common, so holding on it would stop many ordinary ads. `truncated` stays in the log only. Tested with a made-up page with planted instructions (06) |
| A-9 | The caller resubmits a `could_not_scan` address after at least 6 hours. A resubmission within about 7 days queues no new recheck of its own (B-10) | Proposed (caller side); the service README asks callers to re-submit after at least six hours (the 7-day part is in B-10) |
| A-10 | The caller keeps its own record of address, answer and reason. The service keeps no readable address | Proposed |
