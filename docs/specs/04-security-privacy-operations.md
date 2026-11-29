# 04 Security, privacy and operations

Isolation, data handling, spend limits, secrets and known gaps of the LLM scan service.

## Isolation
| ID | Requirement | Status |
|---|---|---|
| S-1 | The service opens pages with its own browser container, with the sandbox on and every Linux capability dropped (one is added back for the sandbox) | Built; Decided 2026-11-16 |
| S-2 | The browser's only way out is the egress proxy. It refuses loopback, private, link-local, metadata and carrier-grade addresses, internal names, and names that resolve to them. Only ports 80 and 443, unless set; on plain http only GET, HEAD and POST. So an ad on another port is always stopped | Built |
| S-3 | The proxy does not start until the operator names extra ranges to block, or says `none` | Built |
| S-4 | The API listens on the local machine only (port 8800) | Built |
| S-5 | Check that the proxy does not refuse good advertisers' sites. Whether it does has not been checked | Proposed |

## Data
| ID | Requirement | Status |
|---|---|---|
| D-1 | Logs hold counts, fixed words, salted hashes of addresses, caller labels and Anthropic request ids: no address, host or page text. A guard checks every line; a line that fails is dropped and counted (`log_rejected`), and the answer is still given. Every refusal writes a line | Built |
| D-7 | How long log files are kept. Today they are never deleted | **Open** |
| D-2 | **Every answered scan's full address, query included,** is stored sealed for the day-7 check; only the scheduler can open it. Deleted after that check (day 7 to 8), at the latest after 10 days | Built |
| D-3 | Anthropic receives the address and the final address without their queries, the title, text, field names, form targets (query cut) and buttons. Google (Web Risk) receives the full address, at the same time as the page is opened and again on day 7, so it can receive an address whose page is then refused | Built |
| D-4 | Advertisers' addresses and page text may be sent to Anthropic and Google | **Open:** needs privacy and legal approval, with D-2 and D-3 as they are |
| D-5 | No page is kept for later review. Keeping public pages only is allowed for tests | Decided 2026-11-23 |
| D-8 | Test pages are kept only for public pages the maintainer collects, encrypted, and deleted after 90 days (owner, 2026-11-23), except pages that join the eval cases (Q-18): those are kept, and the manifest lists their ids. For fresh sets it covers the saved pages, the readers' input and output files and the owner's sheet (Q-23, Q-27, Q-33): they live only in a scratch folder outside the repository never in git, and are deleted 90 days after capture. Both capture commands (the phishing collector, Q-23, and the good-page command, Q-33) write the delete date and the registrable-domain list into the set's manifest. A purge command (part of the collector tooling, run by hand as a runbook step, when due, after the exclusion file is built) deletes every set's pages, reader files and owner sheet whose delete date has passed, prints counts only, and is tested with a fake clock. The manifest's domain list (domains only) is kept after the pages are deleted, in scratch only, never in git. The repository runbook names none of these paths (Q-30). Collected public pages sent to the AI readers (Anthropic) are public pages collected by the maintainer, not advertisers' text, so they are outside D-4. Specs, reports and commit messages hold counts only | Decided 2026-11-23 (retention rule); **Proposed:** the fresh-set storage details, not built |
| D-6 | Never send an advertiser's address to a public scanner | Proposed (an early-phase view; no dated owner decision found) |

## Secrets
| ID | Requirement | Status |
|---|---|---|
| S-6 | Each secret is its own file, mounted read-only only where needed | Built |
| S-7 | Rotate the Anthropic API key on a schedule, and at once whenever it may have been seen outside the key file | **Open:** owner |
| S-8 | Rotate the recheck key pair and the salt without losing data | **Open** (known gap; not built) |

## Limits
| Limit | Value |
|---|---|
| Daily spend | USD 2 by default, UTC day. Each scan first reserves its worst-case cost, so scans stop when less than that is left |
| Total spend | USD 20 by default. **It never resets:** when it is used up, everything stops until it is raised |
| One run | Optional cap, off by default |
| Models | Haiku 45 s, Sonnet 60 s, one retry each |
| Pages opened at once | 2; 10 may wait, each up to 30 seconds |
| Time for one scan | 200 seconds |
| Web Risk tries a day | 1,000, day 0 and day 7 together. Past it the answer is `not_checked` and scanning goes on |

| ID | Requirement | Status |
|---|---|---|
| O-1 | A spend limit (`spend_cap`) or an open alarm (`paused`) refuses new scans with 503; a full queue or the rate limit gives 429. None of them answers `pass` | Built |
| O-2 | An alarm is lifted only by `resume <kind>` on the host, never over the API. The code does not check who runs it: anyone with access to the host can. It does not lift a spend cap | Built |
| O-3 | Set the planned mean cost (a constant in the code) to the expected traffic mix before launch, not to a test sample's mix | **Open** |
| O-6 | Raise the total spend cap before launch | **Open** |
| O-4 | A weekly report gives counts and prints no percentage for a group under 30 pages | Built. The could-not-scan fixes are on `main` since `ac47714` (2026-11-28): `page_*` answers no longer count as Haiku holds or as misses, and are left out of the "without unreadable" hold rate and the per-caller count; rule 4 no longer says unreadable pages are held; pattern lines count them apart; cost and Sonnet share are per judged page; a recheck that still could not scan is counted apart, and one where Sonnet still cannot tell counts as a hold; the hold-rate lines and rules 1, 4 and 5 are reworded. The label `cost per_1000_readable_usd` was kept although it now counts judged pages |
| O-5 | Scan volume, hosting, on-call and restart rules | **Open** |

## Alarms
| Kind | Opens when |
|---|---|
| `meancost` | Mean cost of the last 50 judged scans, from 20 on, passes USD 0.01125 (1.25 times USD 0.009) |
| `refusal_content`, `parse_storm`, `maxtok_storm` | Refusals, unreadable answers or cut answers: more than 10% of the last 50, from 20 on |
| `errors3` | Three judged scans in a row with an API error |
| `credit`, `auth` | The Anthropic account reports a billing or key problem. At once |
| `shape400` | The first call is refused as malformed. At once; needs `resume shape400 --changed` |

## Known gaps in the code
- Compose does not pass `LLMURL_WEBRISK_DAILY_CEILING` to the container. (`LLMURL_COULD_NOT_SCAN` and `LLMURL_SHOP_ROUTING` are passed, on `main` since `ac47714`.)
- No command adds or rotates a caller token; `init` makes only `owner` and `scheduler`.
- A caller label outside `a-z 0-9 _ -` (20 characters) makes all its log lines be dropped.
- After a restart, open reservations stay charged.
- Fixed, and on `main` since `ac47714` (2026-11-28), so no longer gaps:
  - the stack test with real containers expects `could_not_scan`;
  - a dead site on plain http counted as read before the merge (spec 02, `unreadable_gone`);
  - a link that only downloads a file crashed the capture before the merge (B-15);
  - a leak check now runs before publishing (see `AGENTS.md`).
- A 504 keeps the full spend reservation, even if no model ran, so a run of them can use up a day's spend.
- `/internal/recheck6` trusts the id it is sent.
- The containers have no restart policy.
