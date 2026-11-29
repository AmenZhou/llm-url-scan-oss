# 07 Roadmap

Work in progress, industry gaps, open decisions, and what must be true before the service may hold an ad.

## Work that exists
| Work | Spec | State (dated in each row) |
|---|---|---|
| "Could not scan", shop routing, known failures | B-3, B-4, B-7 | **Built.** All phases complete (2026-11-25). **Merged into `main` by the owner on 2026-11-28** (pull request #1, `ac47714`). See README, History |
| Five fixes before the merge (below) | B-3, B-7, B-15, O-4 | **Done 2026-11-26.** Merged 2026-11-28 (`ac47714`) |
| Improve the service on the eval, prove on fresh pages (Q-18, Q-20); then re-run the comparison | B-7, B-14, Q-13, Q-16, Q-18, Q-19, Q-20 | **Complete 2026-11-27.** The prompt decision is B-14 |
| Code review of the branch and the owner's rule fixes (2026-11-27) | B-16, B-17 | Done 2026-11-27: review fixes, wording rules only for pages with no visible field and error titles need an error phrase, `prompt-v5`; leak check clean. Merged 2026-11-28 (`ac47714`) |
| Prove `prompt-v5` on another fresh set: new pages, `prompt-v3` against `prompt-v5` on the same pages, decision rule fixed and hashed before any paid call | B-14, Q-13, Q-19 | **Parked 2026-11-28** (owner): plan kept, not run; `prompt-v5` is already adopted, so the result would not change a decision. Its purpose is covered by the fresh-sets work below |
| Fresh test sets: a phishing collector, an ad-like and hard good-page source, a two-reader label check with the owner's one-time 50-page check, replay and score of the shipped service on confirmed pages, a runbook, and one first set of about 300 + 300 pages (cap USD 5, marked READ) | Q-23 to Q-33, D-8 | **Proposed; not started** (2026-11-29). Labels and size decided 2026-11-28 and 2026-11-29; feeds, live capture and demo stop decided at the spend gate (Q-32). Overlaps the monthly-loop plan (run one after the other) |
| Web Risk listing becomes a hold | B-9 | Plan waiting for go |
| Monthly accuracy loop | 06 | Plan waiting for go |
| Compare versions on the same pages: the comparison set's saved pages, the service replayed in the earlier and the merge version, every rate with and without pages that showed nothing | Q-5, Q-15, Q-16, Q-17 | Scorer and page-text driver built and kept; the comparison ran at the end of the improvement round |

## Fixes before the merge (Decided 2026-11-24)
1. Shop routing off by default, and both settings passed through compose (B-7). Done.
2. The weekly report counts could not scan right (O-4). Done.
3. The container tests expect `could_not_scan` (spec 04, known gaps). Done.
4. A dead site on plain http is `could_not_scan` (B-3). Done.
5. A link that only downloads a file is `could_not_scan` (B-15). Done.

## Proposed launch checklist
Several are complete (2026-11-28, the merge). The list is a proposal; each line gives its own status.

- [ ] D-4: privacy and legal approval for advertisers' pages (Open)
- [ ] Q-11: trial on real ads that holds nothing (Decided 2026-11-24), with limits set beforehand (Open)
- [x] B-3: the branch is merged (Built, `ac47714`, 2026-11-28). The five fixes above were done on 2026-11-26
- [x] B-7: shop routing off by default at merge (Decided 2026-11-24). B-14: the service loads `prompt-v5` (Decided 2026-11-27, replacing "not used"). Both on `main` since `ac47714`
- [ ] B-16: could-not-scan wording narrowed and tested on new pages (Decided 2026-11-24; error titles narrowed and wording rules limited to pages with no visible field (B-17); parked and bot-check wording still to do)
- [x] Settings pass through compose, and the weekly report counts `page_*` right (Decided 2026-11-24; on `main` since `ac47714`)
- [x] A-8: a `pass` whose deciding model reported `injection_text` becomes a `hold`, in the service (Decided 2026-11-28; on `main` since `9bb6458`, pull request #2 merged 2026-11-29). `truncated`: Open again
- [ ] P-4 to P-7: "not sure", reviewer, appeals, cost of a mistake (Open)
- [ ] S-5: the proxy does not refuse good advertisers (Proposed)
- [ ] S-7: the API key is rotated on a schedule (Open)
- [ ] O-3, O-5, O-6, D-7: cost plan, total spend cap, operations and log retention (Open)
- [ ] A-12, A-13: the caller follows `decision != "pass"`, errors and time limit (Proposed)

## Known limits of what is being built
- Fake shops with a price but no listed English phrase, or another currency, are not sent to Sonnet.
- The tests use saved pages; live capture waits for load (up to 60 s, twice) and 5 s more.
- Any caller that tests `decision == "hold"` lets `could_not_scan` through (spec 03, the one rule).
- "Could not scan" stops the ad like a hold; it renames the stop (spec 05).
- The Web Risk work edits the same file as the merged code; it must build on `main` (`ac47714` or later).

## Industry gaps
From public rules read 2026-11-24. **1 to 5 are proposals, not approved.**

| Order | Practice | Service today | Proposal |
|---|---|---|---|
| 1 | Use lists of dangerous sites | Logged only | Optional: hold if Web Risk lists the page |
| 2 | Scan again while the ad runs | One recheck, logged only | Scan busy ads more often, and after a redirect, targeting or spend change or a failed scan |
| 3 | Visit as different visitors | One desktop visitor, one network | Phone and desktop, from the campaign's country |
| 4 | People and appeals | None | Name who decides; an overturned hold is a confirmed mistake |
| 5 | Act on the advertiser | One page at a time | Later: link confirmed bad pages to the account |
| ✓ | Stop ads whose page cannot be read | Held | Keep, as `could_not_scan` |
| ✓ | Cheap check first | Haiku, then Sonnet | Keep |

## Open decisions
| # | Decision | Owner input needed |
|---|---|---|
| 1 | What "not sure" does (P-4) | Hold, run, review, or "could not scan" (added 2026-11-25; for business to decide) |
| 2 | Investment offers, fake downloads, licensed exchanges (kinds 4, 7, 9) | In or out |
| 3 | Who reviews, how an advertiser appeals (P-5, P-6) | Names, time limits |
| 4 | Cost of a mistake, both ways (P-7) | Two figures |
| 5 | Trial length, volume and limits (Q-11) | Figures |
| 6 | Privacy and legal approval (D-4), and the phishing lists' terms | Approval |
| 7 | Whether Web Risk becomes a hold (B-9) | After the day-7 check |
| 8 | Whether anyone labels pages | Answered 2026-11-28 for test sets: two blind AI readers plus a one-time 50-page owner check (Q-26, Q-27, Q-8). Still open for real traffic (Q-9) |
| 10 | Turn shop routing on (B-7) | Answered 2026-11-24: stays off at merge. Open again only with independent evidence (Q-8). 2026-11-25: any-price routing to be tested on new fresh pages; the merge default stays off |
| 11 | A-8: service or caller, and which model's flag counts | Answered 2026-11-28: the service does it; only the deciding model's `injection_text` counts. **Open again:** whether `truncated` counts at all. It is set by the service, not a model, and an ordinary long page is cut too (03, A-8) |
| 12 | May a full address, query included, be stored sealed for 7 to 8 days and sent to Google twice (D-2, D-3) | Yes, or cut the query |
| 13 | What happens to a could-not-scan ad that never becomes readable | To be decided (owner, 2026-11-24) |
| 14 | Use `prompt-v5` (B-14) | Answered 2026-11-27: yes, the service loads it. Earlier answers (2026-11-24, 2026-11-25: not at merge) are replaced |
| 15 | Run the known-failure suite on what ships | Answered 2026-11-28: run it on the merged code (`ac47714`), and again on each change before it is merged |
| 16 | Which clear failures of the fresh set join the eval (Q-18) | **Answered 2026-11-28:** clear failures from a fresh set may join the eval, grouped by kind of failure (06) |
| 17 | Which two public feeds feed the phishing collector (Q-23, Q-32) | Decided at the spend gate, 2026-11-29, by each feed's terms |
| 18 | Live capture on the isolated stack and stopping any service that shares its network for the run (Q-32) | Decided at the spend gate, 2026-11-29. The service is restarted afterwards |
| 19 | Where the good pages come from (Q-24; the hard pages, Q-25, are Proposed) | Decided 2026-11-29: ad libraries if their terms allow automated access, else hand-picked; the owner still judges each source's terms at the spend gate |
| 20 | Whether the readers' disagreement with the owner's label (Q-28) gets a limit | Open; today it is measured and printed beside each result, with no threshold |

## Parked
- **Third-party scanner that sends data to another company:** a later trial needs a new test plan and a new approval.
- **Rule-based service** (a browser-based scanner, a malware scanner and own rules): kept in reserve, not deployed.
- **Public URL-scanning service:** look again if private scans and terms become clear.
