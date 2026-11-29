# 01 Product

Purpose, users, scope and non-goals of the LLM scan service.

## Problem
An ad platform that is open to everyone may have no system that checks the page an ad leads to. A platform may check the form of the address and never open the page. Four kinds of page can harm viewers:

| Kind | Harm |
|---|---|
| Phishing | Steals logins and cards |
| Malware | Infects the device |
| Fake shop | Takes the money |
| Investment or prize scam | Promises, then takes |

Four things make it hard: there is no automatic check, pages change after approval, a bad page can hide from a reviewer (cloaking), and many bad pages are on no list.

## Goals
| ID | Goal | Status |
|---|---|---|
| G-1 | **At submission:** scan the page when an ad is submitted and stop it if it is malicious or a scam | Proposed; the scan is Built, the connection to an ad platform is not |
| G-2 | **Altered page:** scan again later and stop viewers reaching a page that turned bad | Proposed. One recheck after about 6 hours exists, for some pages, and is logged only |
| G-3 | Every answer has a reason a person can act on | Proposed. Reason codes are Built, but `hold_sonnet_verdict` covers a verdict, a refusal, a bad answer and a wrong quote; `sonnet.reason` tells them apart (spec 03) |

## Users
| User | Needs |
|---|---|
| Caller (ad review) | One answer per address; treats anything except `pass` as "stop the ad" (spec 03) |
| Ad reviewer | The reason, to release or refuse a stopped ad. **Open: nobody is named** |
| Advertiser | A way to appeal. **Open: none exists** |
| Service owner | Spend, errors and quality over time |

## In scope
- Phishing (pages that imitate a brand or ask for credentials). Decided.
- "Could not scan" as its own answer. Decided; Built (`ac47714`, 2026-11-28).
- Fake shops. Decided 2026-11-24: in scope, hold (spec 05).
- Investment offers and fake downloads: **Open** (spec 05).

## Not in scope
- Blocking the viewer's click. That is separate ad-platform work.
- Checking downloaded files for malware. (A malware scanner tried in an early phase knew only known malware and is not used.)
- Deciding appeals.
- Acting on the advertiser's account (spec 07).

## Not used, and why
| Option | Why not | Status |
|---|---|---|
| A browser-based scanner, a malware scanner and our own rules (early phase) | The service opens pages itself | Kept in reserve |
| Web Risk alone | It is a list lookup, not a page judge | Optional addition only |
| A public URL-scanning service | Not ready for commercial use: private scans limited, terms for this use not stated | Not used |
| A third-party scanner that sends data to another outside company | Sends page data to another outside company | Not used for now |

## What the service must not claim
- That it blocks anything. Today it is advisory: `"advisory": true` in every answer.
- A success rate on advertisers' pages.
- That an answer of `pass` means a page is safe.
