#!/usr/bin/env python3
"""VIKST CRO audit - public store scanner.

Fetches the public buying path of a store (home, collection, one product,
policies) and pre-fills the automated checks in cro-audit.html.

Usage:
  python3 cro-scan.py store.com            -> writes store.com-scan.json here
  python3 cro-scan.py store.com -o out.json

Stdlib only. Public pages only, no store access needed. Every result carries
the evidence it was based on so the auditor can confirm or override it.
"""
import argparse, html, json, re, sys, time, urllib.request, urllib.error
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse, urljoin

UA = "VIKST-CRO-Audit/1.0 (public-page conversion audit)"
TIMEOUT = 20


def fetch(url, tries=3):
    """Return (status, text, bytes, seconds, final_url). Never raises.
    Paced and retried: Shopify rate-limits fast sequential requests (429)."""
    for i in range(tries):
        time.sleep(1.5 + i * 6)
        res = _fetch(url)
        if res[0] != 429:
            return res
    return res


def _fetch(url):
    t0 = time.time()
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept-Language": "en"})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            raw = r.read()
            return r.status, raw.decode("utf-8", "replace"), len(raw), time.time() - t0, r.geturl()
    except urllib.error.HTTPError as e:
        return e.code, "", 0, time.time() - t0, url
    except Exception as e:  # DNS, TLS, timeout
        return 0, str(e), 0, time.time() - t0, url


def find(pattern, text, flags=re.I):
    return re.search(pattern, text, flags)


def body_text(html):
    """Visible main-content text: drops scripts, styles, header, nav, footer and link labels
    so menu/footer words ("Shipping + Delivery") don't count as on-page content."""
    html = re.sub(r"<(script|style|header|nav|footer|noscript)\b.*?</\1>", " ", html, flags=re.S | re.I)
    html = re.sub(r'<div[^>]+id="shopify-section-[^"]*(?:header|footer|announcement)[^"]*".*?</div>', " ", html, flags=re.S | re.I)
    html = re.sub(r"<a\b[^>]*>.*?</a>", " ", html, flags=re.S | re.I)
    return strip_tags(html)


def strip_tags(s):
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", s)).strip()


def r(status, evidence):
    return {"status": status, "evidence": evidence}


REVIEW_APPS = [("Judge.me", r"judge\.me|jdgm"), ("Loox", r"loox\.io|loox-rating"), ("Okendo", r"okendo"),
               ("Yotpo", r"yotpo"), ("Stamped", r"stamped\.io"), ("Reviews.io", r"reviews\.io|reviewsio"),
               ("Junip", r"junip"), ("Ali Reviews", r"alireviews"), ("Shopify Product Reviews", r"spr-badge|shopify-product-reviews")]
BNPL = [("Tabby", r"tabby"), ("Tamara", r"tamara"), ("Klarna", r"klarna"), ("Afterpay", r"afterpay|clearpay"),
        ("Shop Pay Installments", r"shopify-installments|shop-pay-installments|installments-banner"), ("Postpay", r"postpay")]
PIXELS = [("GA4", r"gtag\(|googletagmanager\.com/gtag|G-[A-Z0-9]{6,}"), ("GTM", r"googletagmanager\.com/gtm"),
          ("Meta", r"connect\.facebook\.net|fbq\("), ("TikTok", r"analytics\.tiktok\.com|ttq\."),
          ("Snapchat", r"sc-static\.net|snaptr\("), ("Pinterest", r"pintrk")]
BEHAVIOUR = [("Microsoft Clarity", r"clarity\.ms"), ("Hotjar", r"hotjar"), ("Lucky Orange", r"luckyorange")]
EMAIL = [("Klaviyo", r"klaviyo"), ("Omnisend", r"omnisend"), ("Mailchimp", r"chimpstatic|mailchimp"),
         ("Privy", r"privy"), ("Shopify Forms", r"shopify-forms|forms\.shopifyapps")]


def names(pairs, text):
    return [n for n, p in pairs if find(p, text)]


def scan(raw_url):
    if not raw_url.startswith("http"):
        raw_url = "https://" + raw_url
    p = urlparse(raw_url)
    base = f"{p.scheme}://{p.netloc}"
    out = {"tool": "vikst-cro-scan", "version": 1, "url": base,
           "scannedAt": datetime.now(timezone.utc).isoformat(timespec="seconds"),
           "pages": {}, "meta": {}, "checks": {}}
    C = out["checks"]

    # ---- Home
    st, home, size, secs, final = fetch(base + "/")
    out["pages"]["home"] = {"url": final, "status": st, "kb": round(size / 1024), "seconds": round(secs, 2)}
    if st != 200:
        out["error"] = f"Home page returned {st or 'no response'}: {home[:160] if st == 0 else ''}".strip()
        return out
    base = "{0.scheme}://{0.netloc}".format(urlparse(final))
    out["url"] = base
    out["warnings"] = []
    asked, got = p.netloc.removeprefix("www."), urlparse(final).netloc.removeprefix("www.")
    if asked != got:
        out["warnings"].append(f"{p.netloc} redirected to {urlparse(final).netloc} - likely a headless storefront or geo redirect; results describe {got}")
    shopify = bool(find(r"cdn\.shopify\.com|Shopify\.shop", home))
    others = [("Salla", r"salla\.(?:sa|network)|cdn\.salla"), ("Zid", r"zid\.store|zidcdn|zid\.sa"), ("WooCommerce", r"woocommerce|wp-content"),
              ("Wix", r"wixstatic|wix\.com"), ("Magento", r"Magento|mage/"), ("BigCommerce", r"bigcommerce"), ("Squarespace", r"squarespace")]
    out["meta"]["platform"] = "Shopify" if shopify else next((n for n, pat in others if find(pat, home)), "Unknown")
    t = find(r"<title[^>]*>(.*?)</title>", home, re.I | re.S)
    out["meta"]["title"] = html.unescape(strip_tags(t.group(1)))[:120] if t else ""
    cur = find(r'Shopify\.currency\s*=\s*\{"active":"([A-Z]{3})"', home)
    out["meta"]["currency"] = cur.group(1) if cur else ""
    lang = find(r'<html[^>]*\blang="([a-zA-Z-]+)"', home)
    out["meta"]["lang"] = lang.group(1) if lang else ""
    hreflangs = sorted(set(re.findall(r'hreflang="([a-zA-Z-]+)"', home)))
    out["meta"]["hreflang"] = hreflangs
    lg = find(r'<img\b[^>]*(?:class|alt|id)="[^"]*logo[^"]*"[^>]*>', home)
    lsrc = lg and (find(r'\ssrc="([^"]+)"', lg.group(0)) or find(r'srcset="([^"\s]+)', lg.group(0)))
    out["meta"]["logo"] = urljoin(base, html.unescape(lsrc.group(1))) if lsrc else ""

    # ---- Product (via products.json on Shopify, else first /products/ link)
    product, pdp, handle = None, "", ""
    if shopify:
        st2, pj, *_ = fetch(base + "/products.json?limit=10")
        try:
            prods = [x for x in json.loads(pj).get("products", []) if x.get("variants")]
            avail = [x for x in prods if any(v.get("available") for v in x["variants"])]
            product = (avail or prods or [None])[0]
            handle = product["handle"] if product else ""
        except Exception:
            pass
    if not handle:
        m = find(r'href="(/(?:[a-z]{2}(?:-[a-z]{2})?/)?products/[^"?#]+)"', home)
        handle = m.group(1).rsplit("/", 1)[-1] if m else ""
    if handle:
        st3, pdp, psize, psecs, pfinal = fetch(f"{base}/products/{handle}")
        out["pages"]["product"] = {"url": pfinal, "status": st3, "kb": round(psize / 1024), "seconds": round(psecs, 2)}
        if st3 != 200:
            pdp = ""

    # ---- Collection
    st4, coll, *_ = fetch(base + "/collections/all")
    out["pages"]["collection"] = {"url": base + "/collections/all", "status": st4}
    if st4 != 200:
        coll = ""

    # ---- Policies
    pol = {}
    for key, path in [("refund", "/policies/refund-policy"), ("shipping", "/policies/shipping-policy")]:
        s, txt, *_ = fetch(base + path)
        pol[key] = s == 200 and len(strip_tags(txt)) > 600
    out["meta"]["policies"] = pol

    if len(home_text := strip_tags(re.sub(r"<script.*?</script>|<style.*?</style>", " ", home, flags=re.S | re.I))) < 400:
        out["warnings"].append("Home page renders mostly with JavaScript - automated results may be incomplete, check manually")
    if not pdp:
        out["warnings"].append("Could not load a product page - product checks left for manual review")
    for k, v in out["pages"].items():
        if v.get("status") == 429:
            out["warnings"].append(f"{k} page rate-limited (429) - re-run the scan in a minute")
    site = home + pdp + coll
    pdp_text = body_text(pdp) if pdp else ""

    # ---- Entry
    h1 = find(r"<h1[^>]*>(.*?)</h1>", home, re.I | re.S)
    h1t = strip_tags(h1.group(1))[:90] if h1 else ""
    if h1t:
        C["e_hero"] = r("partial", f'Home H1: "{h1t}" - confirm it states an outcome, not just a brand line')
    else:
        C["e_hero"] = r("partial", "No H1 on the home page - check the hero headline by eye (also an SEO gap)")
    ann = find(r"announcement", home)
    fs = find(r"free (?:shipping|delivery)|توصيل مجاني|شحن مجاني", home_text)
    if ann and fs:
        C["e_announce"] = r("pass", "Announcement bar present and mentions free shipping/delivery")
    elif ann:
        C["e_announce"] = r("partial", "Announcement bar present - check it carries a live offer or threshold")
    else:
        C["e_announce"] = r("fail", "No announcement bar detected")
    usp_hits = [w for w in ["free shipping", "free delivery", "returns", "exchange", "guarantee", "cash on delivery", "secure"] if w in home_text.lower()]
    C["e_usp"] = r("pass" if len(usp_hits) >= 2 else "partial" if usp_hits else "fail",
                   f"Home mentions: {', '.join(usp_hits) or 'no shipping/returns/guarantee value points'}")

    # ---- Browse
    if find(r'href="[^"]*/search|type="search"|predictive-search', home):
        C["c_search"] = r("pass" if find(r"predictive-search|predictive_search", home) else "partial",
                          "Predictive search found" if find(r"predictive-search", home) else "Search exists, no predictive search detected")
    else:
        C["c_search"] = r("fail", "No search found in the header")
    if coll:
        has_f = find(r"filter\.|facets|data-filter|filter-group", coll)
        has_s = find(r'name="sort_by"|sort_by=', coll)
        C["c_filters"] = r("pass" if has_f and has_s else "partial" if has_f or has_s else "fail",
                           f"/collections/all: filters {'yes' if has_f else 'no'}, sort {'yes' if has_s else 'no'}")

    # ---- Product page
    if product:
        imgs = len(product.get("images", []))
        C["p_images"] = r("pass" if imgs >= 5 else "partial" if imgs >= 3 else "fail",
                          f'"{product["title"][:60]}" has {imgs} image(s)')
        sale = any(v.get("compare_at_price") and float(v["compare_at_price"] or 0) > float(v["price"] or 0) for v in product["variants"])
        out["meta"]["sampleProduct"] = {"title": product["title"], "handle": handle, "images": imgs,
                                        "variants": len(product["variants"]), "onSale": sale}
    if pdp:
        if find(r"deliver|dispatch|ships? (?:in|within|today)|arrives?|توصيل", pdp_text):
            m = find(r"[^.]{0,50}(?:deliver|dispatch|ships|arrive)[^.]{0,60}", pdp_text)
            C["p_delivery"] = r("partial", f'PDP mentions delivery: "{m.group(0).strip()[:110]}" - check it sits near ATC with an ETA' if m else "PDP mentions delivery")
        else:
            C["p_delivery"] = r("fail", "No delivery time or cost wording on the product page")
        recs = find(r"product-recommendations|complementary|frequently bought|rebuy|you may also like|bundle", pdp)
        C["p_upsell"] = r("pass" if recs else "fail", "Recommendations/bundles block on PDP" if recs else "No recommendations, bundles or cross-sell on PDP")
        size_hit = find(r"size (?:guide|chart)|ingredients|dimensions|materials?", pdp_text)
        C["p_size"] = r("partial" if size_hit else "fail", f'PDP mentions "{size_hit.group(0)}"' if size_hit else "No size guide / materials / ingredients info found")

    # ---- Trust
    apps = names(REVIEW_APPS, site)
    on_pdp = names(REVIEW_APPS, pdp)
    if on_pdp:
        C["t_reviews"] = r("pass", f"{', '.join(on_pdp)} on the product page")
    elif apps:
        C["t_reviews"] = r("partial", f"{', '.join(apps)} installed but not seen on the product page")
    elif pdp:
        C["t_reviews"] = r("fail", "No reviews app detected on home or product page")
    out["meta"]["reviewApps"] = apps
    pdp_ret = bool(find(r"return|exchange|refund|استرجاع|استبدال", pdp_text))
    if pol.get("refund") and pdp_ret:
        C["t_returns"] = r("pass", "Refund policy published and returns mentioned on PDP")
    elif pol.get("refund") and pdp:
        C["t_returns"] = r("partial", "Refund policy published, but not summarised on the product page")
    elif not pol.get("refund"):
        C["t_returns"] = r("fail", "No refund policy at /policies/refund-policy")
    wa = find(r"wa\.me/|api\.whatsapp\.com|whatsapp", site)
    chat = find(r"tidio|gorgias|zendesk|intercom|crisp\.chat|tawk\.to|shopify-chat|inbox", site)
    C["t_contact"] = r("pass" if wa or chat else "partial",
                       ("WhatsApp link found" if wa else "Live chat found") if wa or chat else "No WhatsApp or live chat - contact page only")
    pay = find(r"payment-icon|icon--payment|payment_icons|apple[ _-]?pay|visa", site)
    C["t_payment"] = r("pass" if pay else "fail", "Payment icons shown" if pay else "No payment icons found")

    # ---- Cart
    express = find(r"shopify-payment-button|dynamic-checkout|shop-pay|shopify-accelerated-checkout", site)
    C["k_express"] = r("pass" if express else "fail", "Express checkout buttons found" if express else "No Shop Pay / Apple Pay express buttons found")
    bn = names(BNPL, site)
    C["k_bnpl"] = r("pass" if bn else "fail", f"{', '.join(bn)} detected" if bn else "No buy-now-pay-later messaging found")
    if find(r"cart-drawer|cart_drawer|drawer--cart|CartDrawer", home):
        C["k_drawer"] = r("partial", "Cart drawer present - check for a free-shipping progress bar")
    else:
        C["k_drawer"] = r("fail", "No cart drawer - add to cart likely goes to a separate page")

    # ---- Mobile
    scripts = re.findall(r'<script[^>]+src="([^"]+)"', home)
    third = sorted({urlparse(urljoin(base, s)).netloc for s in scripts} - {urlparse(base).netloc, "cdn.shopify.com", ""})
    out["meta"]["thirdPartyHosts"] = third
    kb = out["pages"]["home"]["kb"]
    C["m_weight"] = r("pass" if len(third) <= 8 and kb < 400 else "partial" if len(third) <= 15 else "fail",
                      f"Home HTML {kb} KB, {len(scripts)} external scripts from {len(third)} third-party hosts")
    imgs = re.findall(r"<img\b[^>]*>", home)
    lazy = sum(1 for i in imgs if 'loading="lazy"' in i)
    if imgs:
        C["m_lazy"] = r("pass" if lazy / len(imgs) >= 0.5 else "partial", f"{lazy} of {len(imgs)} images lazy-loaded")
    vp = find(r"<meta[^>]+name=[\"']?viewport", home)
    if not vp:
        C["m_tap"] = r("fail", "No viewport meta tag - the site is not mobile-ready")

    # ---- Market
    if out["meta"]["currency"]:
        C["l_currency"] = r("partial", f"Active currency {out['meta']['currency']} - confirm it matches the target market")
    cod = find(r"cash on delivery|\bCOD\b|الدفع عند الاستلام", site)
    C["l_cod"] = r("pass" if cod else "fail", "Cash on delivery mentioned" if cod else "Cash on delivery not mentioned anywhere on the path")
    ar = "ar" in [h.split("-")[0] for h in hreflangs] or out["meta"]["lang"].startswith("ar") or find(r'href="/ar[/"]', home)
    C["l_lang"] = r("pass" if ar else "fail", "Arabic version found" if ar else "No Arabic version (no ar hreflang or /ar URLs)")
    C["l_whatsapp"] = r("pass" if wa else "fail", "WhatsApp link found" if wa else "No WhatsApp link")

    # ---- Tracking
    px = names(PIXELS, site)
    out["meta"]["pixels"] = px
    core = {"GA4", "GTM"} & set(px) and "Meta" in px
    C["x_pixels"] = r("pass" if core else "partial" if px else "fail", f"Pixels: {', '.join(px) or 'none detected'} (consent tools can hide pixels - confirm in Shopify)")
    bh = names(BEHAVIOUR, site)
    C["x_behaviour"] = r("pass" if bh else "fail", f"{', '.join(bh)} installed" if bh else "No behaviour analytics (Clarity/Hotjar)")
    em = names(EMAIL, site)
    C["x_email"] = r("partial" if em else "fail", f"{', '.join(em)} detected - confirm a welcome flow is live" if em else "No email/SMS capture tool detected")
    return out


def main():
    ap = argparse.ArgumentParser(description="VIKST CRO audit - public store scanner")
    ap.add_argument("url")
    ap.add_argument("-o", "--out")
    a = ap.parse_args()
    res = scan(a.url.strip())
    host = urlparse(res["url"]).netloc or "store"
    path = Path(a.out) if a.out else Path(__file__).with_name(f"{host}-scan.json")
    path.write_text(json.dumps(res, indent=2, ensure_ascii=False))
    if res.get("error"):
        print("Scan failed:", res["error"], file=sys.stderr)
        sys.exit(1)
    counts = {}
    for c in res["checks"].values():
        counts[c["status"]] = counts.get(c["status"], 0) + 1
    print(f"{host}: {len(res['checks'])} checks pre-filled {counts} -> {path}")
    for w in res.get("warnings", []):
        print("  ! " + w)


if __name__ == "__main__":
    main()
