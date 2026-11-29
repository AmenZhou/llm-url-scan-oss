# LLM Scan Service: specs (start here)

> These specs describe the service: its requirements, the decisions behind them and their status. They are a public copy of the maintainer's working specs. Results on private or licensed test data are left out entirely, in numbers and in words.

The LLM scan service takes one web address, opens the page in an isolated browser, asks an LLM whether it is phishing, and answers with a decision and a reason. It is built for ad landing pages. These files say what it must do. They describe the service already built, not a rebuild: `main`, which includes the merges `ac47714` (known failures, could not scan) and `9bb6458` (injection hold).

## The specs
| Spec | Answers |
|---|---|
| [01 Product](01-product.md) | Why it exists, for whom, what is in and out of scope |
| [02 Scan behaviour](02-scan-behaviour.md) | What happens in one scan, and how the decision is made |
| [03 API contract](03-api-contract.md) | What a caller sends and gets back |
| [04 Security, privacy and operations](04-security-privacy-operations.md) | Isolation, data, spend limits, running it |
| [05 Policy](05-policy.md) | Which pages to hold, pass or call "could not scan" |
| [06 Quality](06-quality.md) | How success is measured, and what a change must pass |
| [07 Roadmap](07-roadmap.md) | Gaps, order of work, open decisions |

## How to read a requirement
Each has an ID, such as `B-3`, and a status. **Must** is used only for Built or Decided.

| Status | Meaning |
|---|---|
| **Built** | In the code on `main` |
| **Building** | In the code on a branch, not yet on `main`. Becomes Built only when the branch's final checks pass and it is merged. None today |
| **Decided** | The owner decided it, with a date. With Built or Building beside it, it is in code too; alone, it is not built |
| **Proposed** | A proposal; nobody approved it |
| **Open** | Needs a decision; no default unless stated |
| **Withdrawn** | Was proposed or decided, and is no longer wanted |

If the code and a spec differ, find out which is wrong and fix it. Do not change a status without evidence (a commit, or a dated owner decision).

## History of the built service
| Step | Delivers | Requirements | State |
|---|---|---|---|
| Known failures | "Could not scan" as its own answer, optional shop routing, the page-fact rules, a real-model known-failure test suite, `prompt-v5`, report fixes | B-3, B-4, B-7, B-10, B-14 to B-17, A-11, P-1, P-3, Q-12 | Merged by the owner on 2026-11-28 (pull request #1, `ac47714`) |
| Injection hold | A flagged pass is held as `hold_injection_text` | A-8, Q-12 | Merged by the owner on 2026-11-29 (pull request #2, `9bb6458`) |
| Fresh test sets | Collector, good-page source, two-reader label check, owner check, scoring and runbook | Q-23 to Q-33, D-8 | Proposed; not built |

Going live stays a separate owner decision (Q-8, Q-11).

## Binding owner decisions
| Date | Decision | Spec |
|---|---|---|
| 2026-11-16 | Haiku on every readable page; Sonnet checks some answers again (rule D1a) | B-5, B-6 |
| 2026-11-16 | Web Risk is logged only | B-9 |
| 2026-11-16 | Own isolated capture; no dependency on other scanners or the rule-based service | S-1 |
| 2026-11-23 | Nobody labels pages for now; pages are kept only for public pages we collect ourselves, encrypted, deleted after 90 days; a change goes live only on independent evidence (Web Risk or dataset labels). For test sets this evidence rule changed on 2026-11-28 (see that row) | Q-8, Q-9, D-8 |
| 2026-11-23 | Decision: routing does not go live on AI-sorted evidence alone | B-7, B-14 |
| 2026-11-24 | Unreadable, error, empty, parked and bot-check pages become "could not scan", which stops the ad | B-3, P-3 |
| 2026-11-24 | Fake shops are in scope: hold | Kind 3 in 05 |
| 2026-11-24 | Shop routing is off by default at merge | B-7 |
| 2026-11-24 | A link that only downloads a file becomes "could not scan" | B-15 |
| 2026-11-24 | The could-not-scan wording rules are to be narrowed so they do not stop ordinary short pages, and tested on new pages | B-16 |
| 2026-11-24 | What happens to an ad that stays could-not-scan: to be decided | 07 |
| 2026-11-24 | Web Risk is not used alone; as an addition it is optional | B-9 |
| 2026-11-24 | Before it may hold ads: a trial on real ads that holds nothing | Q-11 |
| 2026-11-24 | The rule-based service is kept in reserve | 07 |
| 2026-11-25 | Whether Sonnet "cannot tell" becomes "could not scan" is a business decision, taken later | P-4, B-8 |
| 2026-11-26 | Every rate is given with and without pages that showed nothing, decided by the service's own page rules; rows without saved pages are marked | Q-15 |
| 2026-11-26 | Reports no longer call unreadable pages the key challenge. Real ads that show nothing still get "could not scan" | Q-1, B-3 |
| 2026-11-26 | Two separate page sets: improve only on the eval, prove once on fresh pages; a comparison set is for comparison only, never tuned on, never added to the eval | Q-16, Q-18 |
| 2026-11-26 | Rates: page lists fixed before scoring, funnel shown, headline on checked labels, "cannot tell" kept in the denominator | Q-19 |
| 2026-11-26 | A combination never run as one check is not reported as a result anywhere; it may be named as a planned test | Q-21 |
| 2026-11-26 | Web Risk and the LLM are compared on checked labels first | Q-22 |
| 2026-11-27 | The service loads `prompt-v5`; replaces the earlier decisions to keep `prompt-v3` | B-14 |
| 2026-11-27 | The could-not-scan wording rules apply only to short pages with no visible field | B-17 |
| 2026-11-27 | An error title needs an error phrase; a bare status number or the bare word "error" is not enough | B-16 |
| 2026-11-28 | The owner merged the known-failures branch into `main` (pull request #1, `ac47714`) | B-3, B-14, B-17 |
| 2026-11-28 | Clear failures from a fresh test set (labels confirmed by two AI readers) may join the known-failure suite | Q-12, Q-18 |
| 2026-11-28 | A flagged pass becomes a hold in the service, on the deciding model's `injection_text` only; whether `truncated` counts is open again | A-8 |
| 2026-11-28 | A further fresh-set test of `prompt-v5` against `prompt-v3` is parked; no routing change for now | B-14, Q-13 |
| 2026-11-28 | Labels for fresh test sets come from two blind AI readers (a page counts only if both confirm) plus a 50-page check by the owner, once per reader method. This replaces "nobody labels" and "AI-sorted labels never decide" for test sets only; real traffic stays unlabelled (Q-9) | Q-8, Q-26, Q-27, Q-28, P-8 |
| 2026-11-29 | A made-up page with planted instructions to the AI joins the known-failure suite, so the suite can show A-8 working | Q-12, A-8 |
| 2026-11-29 | The first fresh set is about 300 phishing and 300 good pages; good pages come from public ad libraries if their terms allow automated collection, else hand-picked; spend cap USD 5 | Q-24, Q-31 |
| 2026-11-29 | The owner merged A-8 into `main` (pull request #2, `9bb6458`) | A-8, Q-12 |

## Data rules for these files
Counts only, and only counts of this repository's own tests. No address, host, title or page text from a test set. Results on public or licensed phishing data are not published.
