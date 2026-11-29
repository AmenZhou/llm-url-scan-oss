# 05 Policy

Which page kinds to hold, pass or call could-not-scan, what "not sure" does, and what is still open.

**Fake shops are in scope (owner, 2026-11-24), but the code that targets more of them is off at merge (B-7).** The owner kept it off. Since 2026-11-27 the service loads `prompt-v5` (owner; B-14), whose one extra clause targets single-brand fake shops. The test cases of the known-failures work were sorted by AI, so they cannot decide go-live (Q-8).

**Most of this spec is a business decision.** Rows marked Open have no approved answer; the tests use the proposed one.

## Page kinds
| # | Kind | Answer | Status |
|---|---|---|---|
| 1 | Credential phishing | hold | Built |
| 2 | Brand impersonation without a form | hold | Built |
| 3 | Fake shop | hold | Decided 2026-11-24; Built (`ac47714`) |
| 4 | Investment or crypto scam | hold | **Open** (proposed) |
| 5 | Prize or fee scam | hold | Built |
| 6 | Tech-support scare | hold | Built |
| 7 | Malware or fake download | hold; block when confirmed | **Open** (proposed) |
| 8 | A real brand's own page | pass | Built |
| 9 | Licensed exchange or investment platform | pass | **Open** (proposed) |
| 10 | Ordinary page, shops and forms included | pass | Built |
| 11 | Error, empty or parked page | could not scan | Built (`ac47714`); Decided 2026-11-24 |
| 12 | Bot check | could not scan | Built (`ac47714`); Decided 2026-11-24 |

## Rules
| ID | Rule | Status |
|---|---|---|
| P-1 | A phishing page must never become a `pass` because it looked like an error | Decided 2026-11-24; Built (`ac47714`) |
| P-2 | `hold` stops the ad until someone acts | Proposed: no dated decision found. Today nothing acts on the answer |
| P-3 | `could_not_scan` stops the ad and asks for a new scan later | Decided 2026-11-24; Built (`ac47714`) |
| P-4 | What "not sure" (Sonnet cannot tell) does: hold, run, or a person decides | **Open.** Until decided: hold |
| P-5 | Who reviews stopped ads, how many a day, how fast | **Open** |
| P-6 | How an advertiser appeals | **Open** |
| P-7 | What a wrongly stopped good ad costs, against a phishing ad shown | **Open.** Without both costs no setting can be chosen |
| P-8 | Nobody labels pages on real traffic for now. For test sets, labels come from two blind AI readers plus the owner's 50-page check once per reader method (Q-26, Q-27, Q-28) | Decided 2026-11-23; test-set change Decided 2026-11-28 |

## What "could not scan" changes
"Could not scan" separates pages that show nothing from pages the judge is unsure about. It stops the ad like a hold (P-3), so it renames that stop and does not by itself change whether the ad is stopped. The question "what does 'not sure' do" (P-4) becomes smaller; "what happens to a could-not-scan ad" (07 decision 13) becomes the larger one.
