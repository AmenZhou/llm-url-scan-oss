"""The D1a routing rule: Haiku judges every readable page; Sonnet re-judges when Haiku holds, cannot tell or fails, or passes a short page.
A-8: a pass is held (hold_injection_text) when the deciding model reported injection_text."""

SHORT_CHARS = 1000      # a page with at most this many characters of text counts as short


def state_of(rec):
    """PASS | HOLD | CANNOT from a model record (CANNOT = CAPTURE outcome or a failed call)."""
    return {"PASS": "PASS", "HOLD": "HOLD"}.get(rec["outcome"], "CANNOT")


def routed_because(h, short, shop=False):
    """Why Sonnet runs, or None. D1a: Sonnet when Haiku holds, cannot decide, or passes with at most 1,000 characters of text,
    or passes a page that shows a price and a cart phrase (shop: the caller's pagefacts.shop_signal)."""
    st = state_of(h)
    if st == "HOLD":
        return "h_hold"
    if st == "CANNOT":
        return "h_failed" if h["outcome"] in ("FAILED", "ERROR") else "h_cannot"
    return "short_pass" if short else "shop_page" if shop else None


def decide(h, s, short, shop=False):
    """h, s: model records (s None when not routed); short: text_chars <= 1000; shop: price + cart phrase. -> {decision, reason, d1a_state, routed_because}.
    An unreadable or could-not-scan page is answered by the caller before any model runs.
    A-8: a pass becomes a hold (d1a_state HOLD) when the deciding model (Sonnet if it ran, else Haiku) reported injection_text.
    The haiku and sonnet records still show that the models passed the page."""
    d = _d1a(h, s, short, shop)
    last = s if d["routed_because"] else h
    if d["decision"] == "pass" and last.get("injection_text") is True:
        return {**d, "decision": "hold", "reason": "hold_injection_text", "d1a_state": "HOLD"}
    return d


def _d1a(h, s, short, shop):
    route = routed_because(h, short, shop)
    if route is None:
        return {"decision": "pass", "reason": "pass_haiku", "d1a_state": "PASS", "routed_because": None}
    st = state_of(s)
    if st == "PASS":
        reason = {"short_pass": "pass_sonnet_confirmed_short", "h_hold": "pass_sonnet_overrode_hold", "shop_page": "pass_sonnet_confirmed_shop"}.get(route, "pass_sonnet_resolved")
        return {"decision": "pass", "reason": reason, "d1a_state": "PASS", "routed_because": route}
    if st == "HOLD":
        return {"decision": "hold", "reason": "hold_sonnet_verdict", "d1a_state": "HOLD", "routed_because": route}
    reason = "hold_sonnet_failed" if s["outcome"] in ("FAILED", "ERROR") else "hold_sonnet_cannot_tell"
    return {"decision": "hold", "reason": reason, "d1a_state": "CANNOT", "routed_because": route}
