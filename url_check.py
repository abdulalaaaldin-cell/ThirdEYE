"""
Link Check: is a URL likely malicious / phishing?

Three kinds of checks, and the result always says which ones actually ran:
1. URL shape (offline, always runs): IP-address hosts, look-alike brand names,
   punycode, risky TLDs, shorteners, "login/verify" bait words, '@' tricks, ...
2. Domain age (free RDAP lookup, no key): brand-new domains are a classic phishing sign.
3. Threat lists (only if a key is in .env): urlscan.io, Google Safe Browsing, VirusTotal, URLhaus.

The suspicious page itself is NEVER downloaded or opened: that would tell the
attacker's server that someone clicked, and could expose this computer.
"""
import base64
import datetime
import ipaddress
import os
import re
from urllib.parse import urlsplit, unquote

import requests

import config  # noqa: F401  (loads .env)

GSB_KEY = os.environ.get("GOOGLE_SAFE_BROWSING_KEY", "").strip()
VT_KEY = os.environ.get("VIRUSTOTAL_API_KEY", "").strip()
URLHAUS_KEY = os.environ.get("URLHAUS_AUTH_KEY", "").strip()
URLSCAN_KEY = os.environ.get("URLSCAN_API_KEY", "").strip()
URLSCAN_WAIT_SECONDS = 30
TIMEOUT = 6

BRANDS = ["paypal", "apple", "icloud", "microsoft", "office365", "outlook", "google", "gmail", "facebook",
          "instagram", "whatsapp", "netflix", "amazon", "binance", "coinbase", "metamask", "dhl", "fedex",
          "aramex", "linkedin", "twitter", "telegram", "steam", "vodafone", "etisalat", "orange", "instapay",
          "fawry", "cib", "banquemisr", "nbe", "alahly"]
# The real sites, so "paypal.com" itself is not flagged for containing "paypal"
OFFICIAL = {"paypal.com", "apple.com", "icloud.com", "microsoft.com", "office365.com", "office.com", "outlook.com",
            "live.com", "google.com", "gmail.com", "youtube.com", "facebook.com", "fb.com", "instagram.com",
            "whatsapp.com", "netflix.com", "amazon.com", "amazon.eg", "binance.com", "coinbase.com", "metamask.io",
            "dhl.com", "fedex.com", "aramex.com", "linkedin.com", "twitter.com", "x.com", "telegram.org", "t.me",
            "steampowered.com", "steamcommunity.com", "vodafone.com.eg", "etisalat.eg", "orange.eg",
            "instapay.eg", "fawry.com", "cibeg.com", "banquemisr.com", "nbe.com.eg", "github.com",
            "microsoftonline.com", "sharepoint.com", "azure.com", "windows.net", "bing.com", "googleapis.com",
            "gstatic.com", "google.com.eg", "fbcdn.net", "paypal.me", "apple.news", "amazon.ae", "amazon.sa"}
RISKY_TLDS = {"zip", "mov", "xyz", "top", "tk", "ml", "ga", "cf", "gq", "work", "click", "link", "rest", "fit",
              "cam", "monster", "quest", "sbs", "cfd", "buzz", "country", "kim", "loan", "men", "icu", "su", "ru"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly", "rb.gy",
              "shorturl.at", "tiny.cc", "rebrand.ly", "s.id", "v.gd", "bit.do", "lnkd.in"}
BAIT_WORDS = ["login", "log-in", "signin", "sign-in", "verify", "verification", "account", "update", "secure",
              "security", "confirm", "password", "wallet", "unlock", "suspend", "billing", "invoice", "bonus",
              "free", "gift", "prize", "claim", "reward", "recover", "support", "webscr", "auth"]


def _registered_domain(host):
    parts = host.split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in ("com", "net", "org", "gov", "edu", "co", "ac"):
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def analyze_shape(url):
    """Returns (points, reasons, parsed) from the URL text alone."""
    findings = []

    def flag(points, reason):
        findings.append((points, reason))

    raw = url.strip()
    if re.match(r"^(javascript|data|vbscript|file):", raw, re.I):
        flag(90, "Uses a dangerous scheme (javascript:/data:/file:) instead of a normal web link")
        return findings, None
    if not re.match(r"^[a-z][a-z0-9+.-]*://", raw, re.I):
        raw = "http://" + raw
    p = urlsplit(raw)
    host = (p.hostname or "").lower().rstrip(".")
    if not host:
        flag(40, "The link has no valid website name")
        return findings, None

    if p.scheme == "http":
        flag(10, "Not encrypted (http, not https)")
    if p.username or "@" in p.netloc:
        flag(35, "Contains '@' before the site name: the real site is what comes after the '@'")
    try:
        ipaddress.ip_address(host)
        flag(35, "Uses a raw IP address instead of a website name")
    except ValueError:
        pass
    if p.port and p.port not in (80, 443):
        flag(10, f"Uses an unusual port ({p.port})")
    if "xn--" in host:
        flag(30, "Uses punycode (xn--): letters that look like normal ones but aren't")
    tld = host.rsplit(".", 1)[-1]
    if tld in RISKY_TLDS:
        flag(15, f"Ends in .{tld}, a domain ending heavily used for scams")
    if host in SHORTENERS:
        flag(15, "A link shortener: the real destination is hidden")
    if host.count(".") >= 4:
        flag(15, f"Many sub-domains ({host.count('.') + 1} parts), a common way to hide the real site")
    reg = _registered_domain(host)
    if "xn--" not in host and (reg.count("-") >= 2 or host.count("-") >= 3):
        flag(10, "Many hyphens in the site name")
    if len(re.findall(r"\d", reg.split(".")[0])) >= 4:
        flag(8, "Many digits in the site name")
    if len(raw) > 100:
        flag(8, f"Very long link ({len(raw)} characters)")
    if raw.count("%") >= 6:
        flag(8, "Heavily encoded characters (%xx), often used to hide text")
    if "//" in (p.path or "")[1:]:
        flag(8, "Contains a second '//' inside the path (possible redirect trick)")

    official = any(host == d or host.endswith("." + d) for d in OFFICIAL)
    text = unquote(host + p.path + "?" + (p.query or "")).lower()
    if not official:
        hit = sorted({b for b in BRANDS if re.search(rf"(?<![a-z]){re.escape(b)}", host) or re.search(rf"[/.\-_]{re.escape(b)}[/.\-_?]", text)})
        if hit:
            flag(35, f"Mentions {', '.join(hit)} but is NOT the official {hit[0]} site (look-alike)")
    bait = sorted({w for w in BAIT_WORDS if w in text})
    if bait and not official:
        flag(min(8 * len(bait), 24), f"Bait words in the link: {', '.join(bait[:5])}")
    return findings, {"host": host, "registered_domain": reg, "official": official, "url": raw}


def domain_age(reg_domain):
    """Free RDAP lookup. Returns (days_old or None, note)."""
    try:
        r = requests.get(f"https://rdap.org/domain/{reg_domain}", timeout=TIMEOUT,
                         headers={"Accept": "application/rdap+json"})
        if r.status_code == 404:
            return None, "not found in the domain registry (may not exist)"
        r.raise_for_status()
        for ev in r.json().get("events", []):
            if ev.get("eventAction") == "registration" and ev.get("eventDate"):
                created = datetime.datetime.fromisoformat(ev["eventDate"].replace("Z", "+00:00"))
                return (datetime.datetime.now(datetime.timezone.utc) - created).days, created.date().isoformat()
        return None, "registry did not give a creation date"
    except Exception:
        return None, "lookup failed (no internet or registry not supported)"


def check_gsb(url):
    r = requests.post(f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={GSB_KEY}", timeout=TIMEOUT, json={
        "client": {"clientId": "thirdeye", "clientVersion": "1.0"},
        "threatInfo": {"threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                       "platformTypes": ["ANY_PLATFORM"], "threatEntryTypes": ["URL"], "threatEntries": [{"url": url}]}})
    r.raise_for_status()
    m = r.json().get("matches", [])
    return (True, "Listed by Google Safe Browsing as " + ", ".join(sorted({x["threatType"] for x in m}))) if m else (False, "Not listed")


def check_vt(url):
    uid = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    r = requests.get(f"https://www.virustotal.com/api/v3/urls/{uid}", headers={"x-apikey": VT_KEY}, timeout=TIMEOUT)
    if r.status_code == 404:
        return False, "Not in VirusTotal's database yet"
    if r.status_code == 429:
        raise RuntimeError("VirusTotal free limit reached (4 checks a minute): try again in a minute")
    r.raise_for_status()
    s = r.json()["data"]["attributes"]["last_analysis_stats"]
    bad = s.get("malicious", 0) + s.get("suspicious", 0)
    return (bad >= 2, f"{bad} of {sum(s.values())} security engines flag it")


def check_urlhaus(url):
    r = requests.post("https://urlhaus-api.abuse.ch/v1/url/", data={"url": url},
                      headers={"Auth-Key": URLHAUS_KEY}, timeout=TIMEOUT)
    r.raise_for_status()
    d = r.json()
    if d.get("query_status") == "ok":
        return True, f"Listed by URLhaus as a malware link ({d.get('threat', 'malware')})"
    return False, "Not listed"


def _urlscan_verdict(uuid):
    r = requests.get(f"https://urlscan.io/api/v1/result/{uuid}/", headers={"API-Key": URLSCAN_KEY}, timeout=TIMEOUT)
    if r.status_code == 404:
        return None                      # scan still running
    r.raise_for_status()
    v = (r.json().get("verdicts") or {}).get("overall") or {}
    return bool(v.get("malicious")), int(v.get("score") or 0), v.get("categories") or [], v.get("brands") or []


def check_urlscan(url):
    """
    urlscan.io: first reuse a recent scan of the same link (no new scan needed);
    otherwise submit one as "unlisted" (not shown in urlscan's public feed) and wait for it.
    urlscan's own servers visit the page, never this computer.
    """
    import time
    h = {"API-Key": URLSCAN_KEY}
    q = 'task.url:"' + url.replace("\\", "\\\\").replace('"', '\\"') + '" AND date:>now-30d'
    uuid, reused = None, False
    try:
        r = requests.get("https://urlscan.io/api/v1/search/", params={"q": q, "size": 1}, headers=h, timeout=TIMEOUT)
        if r.ok and r.json().get("results"):
            uuid, reused = r.json()["results"][0]["_id"], True
    except Exception:
        pass
    if not uuid:
        r = requests.post("https://urlscan.io/api/v1/scan/", headers=h, timeout=TIMEOUT,
                          json={"url": url, "visibility": "unlisted"})
        if r.status_code == 400:
            msg = (r.json().get("description") or r.json().get("message") or "refused").strip()
            return False, f"urlscan would not scan it: {msg}", None
        r.raise_for_status()
        uuid = r.json()["uuid"]
        time.sleep(10)                   # a scan takes ~10-30 seconds
    end = time.time() + URLSCAN_WAIT_SECONDS
    while True:
        res = _urlscan_verdict(uuid)
        if res is not None or time.time() > end:
            break
        time.sleep(3)
    link = f"https://urlscan.io/result/{uuid}/"
    if res is None:
        return False, f"scan still running, check again in a minute ({link})", link
    malicious, score, cats, brands = res
    extra = (" · categories: " + ", ".join(cats) if cats else "") + (" · imitates: " + ", ".join(b.get("name", "") if isinstance(b, dict) else str(b) for b in brands) if brands else "")
    when = "recent scan" if reused else "new scan"
    if malicious:
        return True, f"urlscan ({when}) says MALICIOUS, score {score}{extra}", link
    return False, f"urlscan ({when}): not marked malicious, score {score}{extra}", link


def check_url(url):
    url = (url or "").strip()
    findings, info = analyze_shape(url)
    checks = [{"name": "Link shape", "ran": True, "detail": f"{len(findings)} warning sign(s) found"}]
    score = sum(p for p, _ in findings)
    reasons = [r for _, r in sorted(findings, key=lambda x: -x[0])]
    listed = False

    is_ip = bool(info) and re.fullmatch(r"[\d.]+|[0-9a-f:]+", info["host"]) is not None
    if info and is_ip:
        checks.append({"name": "Domain age", "ran": False, "detail": "not possible for a raw IP address"})
    if info:
        days, note = domain_age(info["registered_domain"]) if not is_ip else (None, None)
        if is_ip:
            pass
        elif days is None:
            checks.append({"name": "Domain age", "ran": False, "detail": note})
        else:
            checks.append({"name": "Domain age", "ran": True, "detail": f"{info['registered_domain']} registered {note} ({days} days ago)"})
            if days < 30:
                score += 35; reasons.insert(0, f"The site was created only {days} days ago")
            elif days < 180:
                score += 15; reasons.append(f"The site is young ({days} days old)")
            elif days > 3 * 365 and not findings:
                reasons.append(f"The site has existed for {days // 365} years")

        if URLSCAN_KEY:
            try:
                hit, detail, link = check_urlscan(info["url"])
                checks.append({"name": "urlscan.io", "ran": True, "detail": detail})
                if hit:
                    listed = True; reasons.insert(0, detail)
            except Exception:
                checks.append({"name": "urlscan.io", "ran": False, "detail": "lookup failed (network or key problem)"})
        for name, key, fn in (("Google Safe Browsing", GSB_KEY, check_gsb), ("VirusTotal", VT_KEY, check_vt),
                              ("URLhaus", URLHAUS_KEY, check_urlhaus)):
            if not key:
                continue    # not set up: don't show it at all
            try:
                hit, detail = fn(info["url"])
                checks.append({"name": name, "ran": True, "detail": detail})
                if hit:
                    listed = True; reasons.insert(0, detail)
            except Exception as e:
                why = str(e) if "limit" in str(e) else "lookup failed (network or key problem)"
                checks.append({"name": name, "ran": False, "detail": why})

    checks.append({"name": "Page content", "ran": True, "detail": "never opened or downloaded, to keep you safe"})
    score = 100 if listed else min(score, 100)
    level = "High" if score >= 60 else "Medium" if score >= 25 else "Low"
    if not reasons:
        reasons = ["No warning signs found in the link"]
    return {"url": url, "host": info["host"] if info else None, "score": score, "level": level,
            "listed_in_threat_list": listed, "reasons": reasons, "checks": checks}
