/* HypeHound v1.0. Checks text for known scam and hype warning signs, in the visitor's own browser. Nothing typed is sent or stored.
   Add to a page:
     <script src="patterns.js"></script>
     <script src="hypehound.js" data-hypehound data-scan=".product-description" data-name="Your Site"></script>
   data-scan (optional): elements to check automatically. data-button="off" hides the floating button. */
(function (root) {
  "use strict";
  var LIB = typeof require === "function" && typeof module === "object" ? require("./patterns.js") : root.HypeHoundPatterns;
  var NEG = /(?:\b(?:not|never|don.t|doesn.t|do not|does not|isn.t|aren.t|can.t|cannot|won.t|nobody|no one|avoid|beware|against|scammers?|scams?|fake)\b|\bno(?! (?:prior |previous )?(?:experience|risk|work|skills?|effort|money|catch|limit)))(?:\W+\w+){0,5}\W*$/i;
  var compiled = LIB.PATTERNS.map(function (p) { return { p: p, re: p.re.map(function (r) { return new RegExp("(?:^|[^a-z0-9])(" + r + ")", "gi"); }) }; });
  var BRANDS = ["paypal", "amazon", "apple", "google", "microsoft", "netflix", "facebook", "instagram", "coinbase", "wellsfargo", "chase", "bankofamerica", "usps", "fedex", "ups", "irs", "venmo", "cashapp", "zelle", "ezpass", "sunpass", "fastrak", "dhl", "walmart", "costco", "citi", "capitalone", "geeksquad", "norton", "mcafee", "medicare", "ssa", "dmv"];

  // True when the words are being reported or denied, as in a news warning or "What it does not do: guarantee income".
  function reported(t) {
    return /\b(?:scammers?|fraudsters?|con artists?|crooks|thieves|criminals?|impost[eo]rs?|victims?|(?:the )?callers? (?:are|is|who|will|then|may|pretend\w*|asks?|tells?|claims?|says?))\b(?:[^.!?]|\.(?=\d))*$/i.test(t) || /\bif (?:someone|anyone|somebody|a (?:stranger|caller|seller)|you(?:'re| are) (?:asked|told)) (?:asks?|tells?|wants?|says?|offers?|to)?[^.!?]*$/i.test(t) || /\b(?:does not|doesn't|do not|don't|will not|won't) (?:do|include|promise|offer|cover|claim)\W*:\s*(?:\w+\W+){0,8}$/i.test(t);
  }

  function links(text) {
    var out = [], m, re = /(?:\bhttps?:\/\/|\bwww\.|(?:^|[\s(<"']))((?:[a-z0-9-]+\.)+(?:[a-z]{2,12})|\d{1,3}(?:\.\d{1,3}){3})(?=[\/?#:\s"'<>),;!]|\.?(?:\s|$))/gi;
    while ((m = re.exec(text)) && out.length < 20) {
      var h = m[1].toLowerCase().replace(/^.*@/, "").replace(/:\d+$/, "").replace(/\.$/, ""), parts = h.split("."), base = parts.slice(-2).join("."), why = "";
      if (/^\d+(\.\d+){3}$/.test(h)) why = "uses a number in place of a name";
      else if (/(^|\.)xn--/.test(h)) why = "uses look-alike letters";
      else if (/(^|[.-])gov([.-])/.test(h) && !/\.gov(\.[a-z]{2})?$/.test(h)) why = "has \"gov\" in it but does not end in .gov";
      else BRANDS.some(function (b) { var t = h.split(/[.\-]/); if (t.indexOf(b) > -1 && base.split(".")[0] !== b) { why = "mentions " + b + " but belongs to " + base; return true; } });
      if (!why && /\.(?:top|xyz|vip|icu|cyou|sbs|cfd|rest|buzz|click|quest|bond|lol|zip|mov)$/.test(h)) why = "ends in ." + parts[parts.length - 1] + ", an ending often used for throwaway sites";
      if (why) out.push({ host: h, why: why });
    }
    return out;
  }

  /* Returns { level: "stop" | "slow" | "clear" | "short", score, signs: [{id,name,w,how,act,quote,source}] } */
  function check(input) {
    var text = String(input == null ? "" : input).replace(/[\u2018\u2019]/g, "'").replace(/[\u201c\u201d]/g, '"').replace(/\s+/g, " ").trim().slice(0, 60000);
    var signs = [];
    if (text.length < 12) return { level: "short", score: 0, signs: signs };
    compiled.forEach(function (c) {
      for (var i = 0; i < c.re.length; i++) {
        var re = c.re[i], m, hit = null; re.lastIndex = 0;
        while ((m = re.exec(text))) {
          var at = m.index + m[0].length - m[1].length, before = text.slice(Math.max(0, at - 90), at).split(/[.!?:;]\s/).pop();
          if (!NEG.test(before) && !reported(text.slice(Math.max(0, at - 260), at))) { hit = m[1]; break; }
          re.lastIndex = m.index + 1;
        }
        if (hit) { var s = LIB.SRC[c.p.src]; signs.push({ id: c.p.id, name: c.p.name, w: c.p.w, how: c.p.how, act: c.p.act, quote: hit.length > 120 ? hit.slice(0, 117) + "..." : hit, source: { name: s[0], url: s[1] } }); break; }
      }
    });
    links(text).forEach(function (l) { signs.push({ id: "link", name: "Suspicious link", w: 5, quote: l.host, how: "This address " + l.why + ". Look-alike addresses copy real companies.", act: "Do not open it. Type the company's address yourself.", source: { name: LIB.SRC.phish[0], url: LIB.SRC.phish[1] } }); });
    signs.sort(function (a, b) { return b.w - a.w; });
    var score = signs.reduce(function (t, s) { return t + s.w; }, 0);
    return { level: signs.some(function (s) { return s.w >= 5; }) || score >= 7 ? "stop" : score >= 2 ? "slow" : "clear", score: score, signs: signs };
  }
  var WORDS = {
    stop: ["Stop. Don't pay yet.", "This has strong warning signs seen in reported scams."],
    slow: ["Slow down and check.", "This has some warning signs. Honest sellers sometimes use them too."],
    clear: ["No known warning signs found.", "That is not proof it is safe. If they contacted you first, rushed you, asked you to keep it secret, or want Zelle, wire, crypto or gift cards, stop anyway."],
    short: ["Paste a little more text.", "Copy the ad, message or sales page so there is enough to check."]
  };
  var NOTE = "Automated check of the words only. It can be wrong, and it does not say any person or company broke the law. It runs on your device and saves nothing.";
  var api = { version: "1.0", library: LIB.version, check: check, words: WORDS, note: NOTE };
  if (typeof module === "object" && module.exports) { module.exports = api; return; }
  root.HypeHound = api;

  /* ---------- website widget ---------- */
  var me = document.currentScript; if (!me || !me.hasAttribute("data-hypehound")) return;
  var CSS = ":host{all:initial}*{box-sizing:border-box;font-family:system-ui,-apple-system,Segoe UI,Arial,sans-serif}.b,.p,.n{color:#1b1720;font-size:16px;line-height:1.45}.b{position:fixed;right:16px;bottom:16px;z-index:2147483000;min-height:48px;padding:0 18px;border:2px solid #1b1720;border-radius:24px;background:#ffd23f;font-weight:700;cursor:pointer}.p{position:fixed;right:16px;bottom:76px;z-index:2147483000;width:min(400px,calc(100vw - 32px));max-height:min(640px,calc(100vh - 100px));overflow:auto;background:#fff;border:2px solid #1b1720;border-radius:14px;padding:18px}.p[hidden]{display:none}h2{font-size:20px;margin:0 0 6px}h3{font-size:16px;margin:14px 0 2px}p{margin:0 0 8px}textarea{width:100%;height:110px;padding:10px;font-size:16px;border:2px solid #1b1720;border-radius:8px;background:#fff;color:#1b1720}button.go{margin-top:8px;min-height:44px;padding:0 16px;border:0;border-radius:8px;background:#1b1720;color:#fff;font-size:16px;font-weight:700;cursor:pointer}.x{float:right;min-width:44px;min-height:44px;margin:-10px -10px 0 0;border:0;background:none;color:#1b1720;font-size:22px;cursor:pointer}.v{margin:14px 0 8px;padding:12px;border-radius:8px;background:#e9e6ef}.v.stop,.n.stop{background:#ffd9d4}.v.slow,.n.slow{background:#fff0bf}.v b{display:block;font-size:18px}.s,.q{font-size:14px;color:#4a4453}.n{margin:10px 0;padding:12px 14px;border:2px solid #1b1720;border-radius:10px}summary{cursor:pointer;min-height:32px;font-weight:700}a{color:#0b4f8a}:focus-visible{outline:3px solid #0b4f8a;outline-offset:2px}";
  function el(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }
  function host() { var h = document.createElement("div"), r = h.attachShadow({ mode: "open" }), st = el("style"); st.textContent = CSS; r.appendChild(st); return { h: h, r: r }; }
  function signList(res, into) {
    res.signs.forEach(function (s) {
      into.appendChild(el("h3", "", s.name)); into.appendChild(el("p", "q", "Words that matched: \u201c" + s.quote + "\u201d"));
      into.appendChild(el("p", "", "How it works: " + s.how)); into.appendChild(el("p", "", "What to do: " + s.act));
      var p = el("p", "s", "Source: "), a = el("a", "", s.source.name); a.href = s.source.url; a.target = "_blank"; a.rel = "noopener noreferrer"; p.appendChild(a); into.appendChild(p);
    });
  }
  function start() {
    var name = me.getAttribute("data-name") || "this site", sel = me.getAttribute("data-scan");
    if (sel) {
      var nodes = []; try { nodes = document.querySelectorAll(sel); } catch (e) { console.warn("HypeHound: data-scan is not a valid selector"); }
      Array.prototype.slice.call(nodes, 0, 200).forEach(function (n) {
        if (n.hasAttribute("data-hh-done")) return; n.setAttribute("data-hh-done", ""); var res = check(n.innerText || n.textContent);
        if (res.level !== "stop" && res.level !== "slow") return;
        var w = host(), box = el("div", "n " + res.level); box.setAttribute("role", "note"); box.appendChild(el("b", "", WORDS[res.level][0])); box.appendChild(el("p", "", WORDS[res.level][1]));
        var d = el("details"); d.appendChild(el("summary", "", "See the " + res.signs.length + (res.signs.length === 1 ? " sign" : " signs") + " HypeHound found")); signList(res, d); d.appendChild(el("p", "s", NOTE)); box.appendChild(d); w.r.appendChild(box); n.parentNode.insertBefore(w.h, n);
      });
    }
    if (me.getAttribute("data-button") === "off") return;
    var w = host(), b = el("button", "b", "Is this a scam?"), p = el("div", "p"); b.type = "button"; b.setAttribute("aria-expanded", "false"); p.hidden = true; p.setAttribute("role", "dialog"); p.setAttribute("aria-label", "HypeHound scam check");
    var x = el("button", "x", "\u00d7"); x.type = "button"; x.setAttribute("aria-label", "Close"); p.appendChild(x); p.appendChild(el("h2", "", "Check it before you pay")); p.appendChild(el("p", "", "Paste an ad, message or sales page. HypeHound is an automated tool on " + name + ", not a person."));
    var t = el("textarea"); t.setAttribute("aria-label", "Text to check"); p.appendChild(t); var g = el("button", "go", "Check it"); g.type = "button"; p.appendChild(g); var o = el("div"); o.setAttribute("aria-live", "polite"); p.appendChild(o); p.appendChild(el("p", "s", NOTE));
    function show(v) { p.hidden = !v; b.setAttribute("aria-expanded", String(v)); (v ? t : b).focus(); }
    b.onclick = function () { show(p.hidden); }; x.onclick = function () { show(false); }; p.onkeydown = function (e) { if (e.key === "Escape") show(false); };
    g.onclick = function () { var r = check(t.value); o.textContent = ""; var v = el("div", "v " + r.level); v.appendChild(el("b", "", WORDS[r.level][0])); v.appendChild(el("span", "", WORDS[r.level][1])); o.appendChild(v); signList(r, o); };
    w.r.appendChild(b); w.r.appendChild(p); document.body.appendChild(w.h);
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start); else start();
})(typeof self !== "undefined" ? self : this);
