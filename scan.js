/* VIKST CRO audit - in-browser store scanner (port of cro-scan.py, same check ids and output).
   Fetches the public buying path through the fetch proxy (worker/proxy.js), because browsers
   can't read other sites' HTML. vikstScan(url, proxy, onStep) -> scan object. */
(function () {
  const TIMEOUT = 25000;
  const sleep = ms => new Promise(r => setTimeout(r, ms));

  async function _fetch(url, proxy) {
    const t0 = performance.now();
    const ctl = new AbortController(); const tm = setTimeout(() => ctl.abort(), TIMEOUT);
    try {
      const r = await fetch(proxy + (proxy.includes('?') ? '&' : '?') + 'url=' + encodeURIComponent(url), { signal: ctl.signal });
      const text = await r.text();
      if (r.status === 403 || (r.status === 400 && !r.headers.get('X-Status'))) throw new Error('Proxy refused: ' + text.slice(0, 80));
      const st = +(r.headers.get('X-Status') || 0);
      return { status: st, text: st === 200 ? text : (st === 0 ? text : ''), bytes: st === 200 ? new Blob([text]).size : 0,
               seconds: (performance.now() - t0) / 1000, final: r.headers.get('X-Final-Url') || url };
    } catch (e) {
      if (/^Proxy refused/.test(e.message)) throw e;
      return { status: 0, text: e.name === 'AbortError' ? 'timed out' : String(e.message || e), bytes: 0, seconds: (performance.now() - t0) / 1000, final: url };
    } finally { clearTimeout(tm); }
  }
  // Paced and retried: Shopify rate-limits fast sequential requests (429).
  async function get(url, proxy) {
    let res;
    for (let i = 0; i < 3; i++) {
      await sleep(800 + i * 6000);
      res = await _fetch(url, proxy);
      if (res.status !== 429) return res;
    }
    return res;
  }

  const find = (p, t, fl = 'i') => (t || '').match(new RegExp(p, fl));
  const stripTags = s => s.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
  const unescape = s => { const d = document.createElement('textarea'); d.innerHTML = s; return d.value; };
  function bodyText(h) {
    h = h.replace(/<(script|style|header|nav|footer|noscript)\b[\s\S]*?<\/\1>/gi, ' ');
    h = h.replace(/<div[^>]+id="shopify-section-[^"]*(?:header|footer|announcement)[^"]*"[\s\S]*?<\/div>/gi, ' ');
    h = h.replace(/<a\b[^>]*>[\s\S]*?<\/a>/gi, ' ');
    return stripTags(h);
  }
  const R = (status, evidence) => ({ status, evidence });
  const names = (pairs, t) => pairs.filter(([, p]) => find(p, t)).map(([n]) => n);
  const netloc = u => { try { return new URL(u).host; } catch (e) { return ''; } };
  const origin = u => { const x = new URL(u); return x.protocol + '//' + x.host; };

  const REVIEW_APPS = [['Judge.me', 'judge\\.me|jdgm'], ['Loox', 'loox\\.io|loox-rating'], ['Okendo', 'okendo'],
    ['Yotpo', 'yotpo'], ['Stamped', 'stamped\\.io'], ['Reviews.io', 'reviews\\.io|reviewsio'],
    ['Junip', 'junip'], ['Ali Reviews', 'alireviews'], ['Shopify Product Reviews', 'spr-badge|shopify-product-reviews']];
  const BNPL = [['Tabby', 'tabby'], ['Tamara', 'tamara'], ['Klarna', 'klarna'], ['Afterpay', 'afterpay|clearpay'],
    ['Shop Pay Installments', 'shopify-installments|shop-pay-installments|installments-banner'], ['Postpay', 'postpay']];
  const PIXELS = [['GA4', 'gtag\\(|googletagmanager\\.com/gtag|G-[A-Z0-9]{6,}'], ['GTM', 'googletagmanager\\.com/gtm'],
    ['Meta', 'connect\\.facebook\\.net|fbq\\('], ['TikTok', 'analytics\\.tiktok\\.com|ttq\\.'],
    ['Snapchat', 'sc-static\\.net|snaptr\\('], ['Pinterest', 'pintrk']];
  const BEHAVIOUR = [['Microsoft Clarity', 'clarity\\.ms'], ['Hotjar', 'hotjar'], ['Lucky Orange', 'luckyorange']];
  const EMAIL = [['Klaviyo', 'klaviyo'], ['Omnisend', 'omnisend'], ['Mailchimp', 'chimpstatic|mailchimp'],
    ['Privy', 'privy'], ['Shopify Forms', 'shopify-forms|forms\\.shopifyapps']];
  const OTHERS = [['Salla', 'salla\\.(?:sa|network)|cdn\\.salla'], ['Zid', 'zid\\.store|zidcdn|zid\\.sa'], ['WooCommerce', 'woocommerce|wp-content'],
    ['Wix', 'wixstatic|wix\\.com'], ['Magento', 'Magento|mage/'], ['BigCommerce', 'bigcommerce'], ['Squarespace', 'squarespace']];

  async function scan(rawUrl, proxy, onStep = () => {}) {
    rawUrl = rawUrl.trim();
    if (!/^http/i.test(rawUrl)) rawUrl = 'https://' + rawUrl;
    const asked = new URL(rawUrl);
    let base = origin(rawUrl);
    const out = { tool: 'vikst-cro-scan', version: 1, url: base, scannedAt: new Date().toISOString().replace(/\.\d+Z$/, '+00:00'),
                  pages: {}, meta: {}, checks: {} };
    const C = out.checks;

    // ---- Home
    onStep('Home page');
    let h = await get(base + '/', proxy);
    const home = h.text;
    out.pages.home = { url: h.final, status: h.status, kb: Math.round(h.bytes / 1024), seconds: +h.seconds.toFixed(2) };
    if (h.status !== 200) { out.error = `Home page returned ${h.status || 'no response'}${h.status === 0 ? ': ' + home.slice(0, 160) : ''}`; return out; }
    base = origin(h.final); out.url = base; out.warnings = [];
    const a = asked.host.replace(/^www\./, ''), g = new URL(h.final).host.replace(/^www\./, '');
    if (a !== g) out.warnings.push(`${asked.host} redirected to ${new URL(h.final).host} - likely a headless storefront or geo redirect; results describe ${g}`);
    const shopify = !!find('cdn\\.shopify\\.com|Shopify\\.shop', home);
    out.meta.platform = shopify ? 'Shopify' : ((OTHERS.find(([, p]) => find(p, home)) || ['Unknown'])[0]);
    const t = find('<title[^>]*>([\\s\\S]*?)</title>', home);
    out.meta.title = t ? unescape(stripTags(t[1])).slice(0, 120) : '';
    const cur = find('Shopify\\.currency\\s*=\\s*\\{"active":"([A-Z]{3})"', home);
    out.meta.currency = cur ? cur[1] : '';
    const lang = find('<html[^>]*\\blang="([a-zA-Z-]+)"', home);
    out.meta.lang = lang ? lang[1] : '';
    const hreflangs = [...new Set([...home.matchAll(/hreflang="([a-zA-Z-]+)"/g)].map(m => m[1]))].sort();
    out.meta.hreflang = hreflangs;
    // Store logo: first <img> whose class/alt/id says logo (Shopify themes: header__heading-logo, header-logo__image)
    const lg = find('<img\\b[^>]*(?:class|alt|id)="[^"]*logo[^"]*"[^>]*>', home);
    const lsrc = lg && (find('\\ssrc="([^"]+)"', lg[0]) || find('srcset="([^"\\s]+)', lg[0]));
    out.meta.logo = lsrc ? new URL(unescape(lsrc[1]), base).href : '';

    // ---- Product (products.json on Shopify, else first /products/ link)
    let product = null, pdp = '', handle = '';
    if (shopify) {
      onStep('Product catalogue');
      const pj = await get(base + '/products.json?limit=10', proxy);
      try {
        const prods = (JSON.parse(pj.text).products || []).filter(x => x.variants && x.variants.length);
        const avail = prods.filter(x => x.variants.some(v => v.available));
        product = (avail.length ? avail : prods)[0] || null;
        handle = product ? product.handle : '';
      } catch (e) {}
    }
    if (!handle) {
      const m = find('href="(/(?:[a-z]{2}(?:-[a-z]{2})?/)?products/[^"?#]+)"', home);
      handle = m ? m[1].split('/').pop() : '';
    }
    if (handle) {
      onStep('Product page');
      const p = await get(`${base}/products/${handle}`, proxy);
      out.pages.product = { url: p.final, status: p.status, kb: Math.round(p.bytes / 1024), seconds: +p.seconds.toFixed(2) };
      pdp = p.status === 200 ? p.text : '';
    }

    // ---- Collection
    onStep('Collection page');
    const c = await get(base + '/collections/all', proxy);
    out.pages.collection = { url: base + '/collections/all', status: c.status };
    const coll = c.status === 200 ? c.text : '';

    // ---- Policies
    onStep('Policies');
    const pol = {};
    for (const [key, path] of [['refund', '/policies/refund-policy'], ['shipping', '/policies/shipping-policy']]) {
      const s = await get(base + path, proxy);
      pol[key] = s.status === 200 && stripTags(s.text).length > 600;
    }
    out.meta.policies = pol;

    const homeText = stripTags(home.replace(/<script[\s\S]*?<\/script>|<style[\s\S]*?<\/style>/gi, ' '));
    if (homeText.length < 400) out.warnings.push('Home page renders mostly with JavaScript - automated results may be incomplete, check manually');
    if (!pdp) out.warnings.push('Could not load a product page - product checks left for manual review');
    Object.entries(out.pages).forEach(([k, v]) => { if (v.status === 429) out.warnings.push(`${k} page rate-limited (429) - re-run the scan in a minute`); });
    const site = home + pdp + coll;
    const pdpText = pdp ? bodyText(pdp) : '';

    // ---- Entry
    const h1 = find('<h1[^>]*>([\\s\\S]*?)</h1>', home);
    const h1t = h1 ? stripTags(h1[1]).slice(0, 90) : '';
    C.e_hero = h1t ? R('partial', `Home H1: "${h1t}" - confirm it states an outcome, not just a brand line`)
                   : R('partial', 'No H1 on the home page - check the hero headline by eye (also an SEO gap)');
    const ann = find('announcement', home);
    const fs = find('free (?:shipping|delivery)|توصيل مجاني|شحن مجاني', homeText);
    C.e_announce = ann && fs ? R('pass', 'Announcement bar present and mentions free shipping/delivery')
                 : ann ? R('partial', 'Announcement bar present - check it carries a live offer or threshold')
                 : R('fail', 'No announcement bar detected');
    const usp = ['free shipping', 'free delivery', 'returns', 'exchange', 'guarantee', 'cash on delivery', 'secure'].filter(w => homeText.toLowerCase().includes(w));
    C.e_usp = R(usp.length >= 2 ? 'pass' : usp.length ? 'partial' : 'fail', `Home mentions: ${usp.join(', ') || 'no shipping/returns/guarantee value points'}`);

    // ---- Browse
    if (find('href="[^"]*/search|type="search"|predictive-search', home)) {
      const pr = find('predictive-search|predictive_search', home);
      C.c_search = R(pr ? 'pass' : 'partial', find('predictive-search', home) ? 'Predictive search found' : 'Search exists, no predictive search detected');
    } else C.c_search = R('fail', 'No search found in the header');
    if (coll) {
      const hf = find('filter\\.|facets|data-filter|filter-group', coll), hs = find('name="sort_by"|sort_by=', coll);
      C.c_filters = R(hf && hs ? 'pass' : hf || hs ? 'partial' : 'fail', `/collections/all: filters ${hf ? 'yes' : 'no'}, sort ${hs ? 'yes' : 'no'}`);
    }

    // ---- Product page
    if (product) {
      const n = (product.images || []).length;
      C.p_images = R(n >= 5 ? 'pass' : n >= 3 ? 'partial' : 'fail', `"${product.title.slice(0, 60)}" has ${n} image(s)`);
      const sale = product.variants.some(v => v.compare_at_price && parseFloat(v.compare_at_price || 0) > parseFloat(v.price || 0));
      out.meta.sampleProduct = { title: product.title, handle, images: n, variants: product.variants.length, onSale: sale };
    }
    if (pdp) {
      if (find('deliver|dispatch|ships? (?:in|within|today)|arrives?|توصيل', pdpText)) {
        const m = find('[^.]{0,50}(?:deliver|dispatch|ships|arrive)[^.]{0,60}', pdpText);
        C.p_delivery = R('partial', m ? `PDP mentions delivery: "${m[0].trim().slice(0, 110)}" - check it sits near ATC with an ETA` : 'PDP mentions delivery');
      } else C.p_delivery = R('fail', 'No delivery time or cost wording on the product page');
      const recs = find('product-recommendations|complementary|frequently bought|rebuy|you may also like|bundle', pdp);
      C.p_upsell = R(recs ? 'pass' : 'fail', recs ? 'Recommendations/bundles block on PDP' : 'No recommendations, bundles or cross-sell on PDP');
      const sz = find('size (?:guide|chart)|ingredients|dimensions|materials?', pdpText);
      C.p_size = R(sz ? 'partial' : 'fail', sz ? `PDP mentions "${sz[0]}"` : 'No size guide / materials / ingredients info found');
    }

    // ---- Trust
    const apps = names(REVIEW_APPS, site), onPdp = names(REVIEW_APPS, pdp);
    if (onPdp.length) C.t_reviews = R('pass', `${onPdp.join(', ')} on the product page`);
    else if (apps.length) C.t_reviews = R('partial', `${apps.join(', ')} installed but not seen on the product page`);
    else if (pdp) C.t_reviews = R('fail', 'No reviews app detected on home or product page');
    out.meta.reviewApps = apps;
    const pdpRet = !!find('return|exchange|refund|استرجاع|استبدال', pdpText);
    if (pol.refund && pdpRet) C.t_returns = R('pass', 'Refund policy published and returns mentioned on PDP');
    else if (pol.refund && pdp) C.t_returns = R('partial', 'Refund policy published, but not summarised on the product page');
    else if (!pol.refund) C.t_returns = R('fail', 'No refund policy at /policies/refund-policy');
    const wa = find('wa\\.me/|api\\.whatsapp\\.com|whatsapp', site);
    const chat = find('tidio|gorgias|zendesk|intercom|crisp\\.chat|tawk\\.to|shopify-chat|inbox', site);
    C.t_contact = R(wa || chat ? 'pass' : 'partial', wa || chat ? (wa ? 'WhatsApp link found' : 'Live chat found') : 'No WhatsApp or live chat - contact page only');
    const pay = find('payment-icon|icon--payment|payment_icons|apple[ _-]?pay|visa', site);
    C.t_payment = R(pay ? 'pass' : 'fail', pay ? 'Payment icons shown' : 'No payment icons found');

    // ---- Cart
    const ex = find('shopify-payment-button|dynamic-checkout|shop-pay|shopify-accelerated-checkout', site);
    C.k_express = R(ex ? 'pass' : 'fail', ex ? 'Express checkout buttons found' : 'No Shop Pay / Apple Pay express buttons found');
    const bn = names(BNPL, site);
    C.k_bnpl = R(bn.length ? 'pass' : 'fail', bn.length ? `${bn.join(', ')} detected` : 'No buy-now-pay-later messaging found');
    C.k_drawer = find('cart-drawer|cart_drawer|drawer--cart|CartDrawer', home)
      ? R('partial', 'Cart drawer present - check for a free-shipping progress bar')
      : R('fail', 'No cart drawer - add to cart likely goes to a separate page');

    // ---- Mobile
    const scripts = [...home.matchAll(/<script[^>]+src="([^"]+)"/gi)].map(m => m[1]);
    const own = new URL(base).host;
    const third = [...new Set(scripts.map(s => { try { return new URL(unescape(s), base).host; } catch (e) { return ''; } }))]
      .filter(x => x && x !== own && x !== 'cdn.shopify.com').sort();
    out.meta.thirdPartyHosts = third;
    const kb = out.pages.home.kb;
    C.m_weight = R(third.length <= 8 && kb < 400 ? 'pass' : third.length <= 15 ? 'partial' : 'fail',
                   `Home HTML ${kb} KB, ${scripts.length} external scripts from ${third.length} third-party hosts`);
    const imgs = home.match(/<img\b[^>]*>/gi) || [];
    const lazy = imgs.filter(i => i.includes('loading="lazy"')).length;
    if (imgs.length) C.m_lazy = R(lazy / imgs.length >= 0.5 ? 'pass' : 'partial', `${lazy} of ${imgs.length} images lazy-loaded`);
    if (!find('<meta[^>]+name=["\']?viewport', home)) C.m_tap = R('fail', 'No viewport meta tag - the site is not mobile-ready');

    // ---- Market
    if (out.meta.currency) C.l_currency = R('partial', `Active currency ${out.meta.currency} - confirm it matches the target market`);
    const cod = find('cash on delivery|\\bCOD\\b|الدفع عند الاستلام', site);
    C.l_cod = R(cod ? 'pass' : 'fail', cod ? 'Cash on delivery mentioned' : 'Cash on delivery not mentioned anywhere on the path');
    const ar = hreflangs.map(x => x.split('-')[0]).includes('ar') || out.meta.lang.startsWith('ar') || find('href="/ar[/"]', home);
    C.l_lang = R(ar ? 'pass' : 'fail', ar ? 'Arabic version found' : 'No Arabic version (no ar hreflang or /ar URLs)');
    C.l_whatsapp = R(wa ? 'pass' : 'fail', wa ? 'WhatsApp link found' : 'No WhatsApp link');

    // ---- Tracking
    const px = names(PIXELS, site);
    out.meta.pixels = px;
    const core = (px.includes('GA4') || px.includes('GTM')) && px.includes('Meta');
    C.x_pixels = R(core ? 'pass' : px.length ? 'partial' : 'fail', `Pixels: ${px.join(', ') || 'none detected'} (consent tools can hide pixels - confirm in Shopify)`);
    const bh = names(BEHAVIOUR, site);
    C.x_behaviour = R(bh.length ? 'pass' : 'fail', bh.length ? `${bh.join(', ')} installed` : 'No behaviour analytics (Clarity/Hotjar)');
    const em = names(EMAIL, site);
    C.x_email = R(em.length ? 'partial' : 'fail', em.length ? `${em.join(', ')} detected - confirm a welcome flow is live` : 'No email/SMS capture tool detected');
    return out;
  }
  window.vikstScan = scan;
})();
