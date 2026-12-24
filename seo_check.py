"""Free on-page SEO snapshot for palmettoaiautomation.com/free-seo-check.html.

GET /seo-check?url=https://example.com  ->  JSON {url, final_url, score, grade, checks[]}

Safety (this fetches visitor-supplied URLs):
  * http/https only, ports 80/443 only, no credentials in the URL
  * every hostname is resolved and EVERY address must be public (no private,
    loopback, link-local, multicast, reserved, CGNAT, or metadata ranges)
  * the socket connects to the already-validated IP (no DNS-rebinding window);
    TLS still verifies the certificate against the real hostname
  * redirects followed manually (max 4), each hop re-validated
  * 8 s timeout per request, 1.5 MB body cap, HTML only
  * per-IP rate limit (6 checks / 10 min) + small global concurrency cap
"""
from __future__ import annotations

import http.client
import ipaddress
import re
import socket
import ssl
import threading
import time
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

UA = "PalmettoAI-SEO-Check/1.0 (+https://palmettoaiautomation.com/free-seo-check.html)"
TIMEOUT = 8
MAX_BYTES = 1_500_000
MAX_REDIRECTS = 4

_CGNAT = ipaddress.ip_network("100.64.0.0/10")


class CheckError(Exception):
    """User-facing error (safe to show)."""


def _public_ip(ip: str) -> bool:
    a = ipaddress.ip_address(ip)
    if isinstance(a, ipaddress.IPv6Address) and a.ipv4_mapped:
        a = a.ipv4_mapped
    return not (a.is_private or a.is_loopback or a.is_link_local or a.is_multicast
                or a.is_reserved or a.is_unspecified or (a.version == 4 and a in _CGNAT))


def normalize_url(raw: str) -> str:
    raw = (raw or "").strip()
    if not raw:
        raise CheckError("Enter your website address.")
    if len(raw) > 300:
        raise CheckError("That address is too long.")
    if not re.match(r"^https?://", raw, re.I):
        raw = "https://" + raw
    parts = urlsplit(raw)
    if parts.scheme.lower() not in ("http", "https"):
        raise CheckError("Only http and https websites can be checked.")
    if parts.username or parts.password:
        raise CheckError("Remove the username/password from the address.")
    host = (parts.hostname or "").lower().rstrip(".")
    if not host or "." not in host:
        raise CheckError("That doesn't look like a website address.")
    if parts.port not in (None, 80, 443):
        raise CheckError("Only standard web ports can be checked.")
    return raw


def resolve_public(host: str, port: int) -> str:
    try:
        ipaddress.ip_address(host)
        raise CheckError("Enter a domain name, not an IP address.")
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        raise CheckError("We couldn't find that website. Check the spelling.")
    ips = [i[4][0] for i in infos]
    if not ips or not all(_public_ip(ip) for ip in ips):
        raise CheckError("That address can't be checked.")
    return ips[0]


class _PinnedHTTP(http.client.HTTPConnection):
    def __init__(self, host, ip, port, timeout):
        super().__init__(host, port, timeout=timeout)
        self._ip = ip

    def connect(self):
        self.sock = socket.create_connection((self._ip, self.port), self.timeout)


class _PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self, host, ip, port, timeout):
        super().__init__(host, port, timeout=timeout, context=ssl.create_default_context())
        self._ip = ip

    def connect(self):
        sock = socket.create_connection((self._ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def fetch(url: str, want_html=True):
    """Returns (final_url, status, headers{lower}, body_text, elapsed_ms, hops)."""
    hops = 0
    t0 = time.monotonic()
    while True:
        parts = urlsplit(url)
        https = parts.scheme.lower() == "https"
        port = parts.port or (443 if https else 80)
        host = parts.hostname.lower().rstrip(".")
        ip = resolve_public(host, port)
        conn = (_PinnedHTTPS if https else _PinnedHTTP)(host, ip, port, TIMEOUT)
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        try:
            conn.request("GET", path, headers={"User-Agent": UA, "Accept": "text/html,*/*;q=0.5",
                                               "Accept-Encoding": "identity", "Host": parts.netloc})
            resp = conn.getresponse()
            headers = {k.lower(): v for k, v in resp.getheaders()}
            if resp.status in (301, 302, 303, 307, 308) and headers.get("location"):
                hops += 1
                if hops > MAX_REDIRECTS:
                    raise CheckError("That website redirects too many times.")
                nxt = urljoin(url, headers["location"])
                normalize_url(nxt)
                url = nxt
                continue
            body = resp.read(MAX_BYTES + 1)[:MAX_BYTES]
        except ssl.SSLError:
            raise CheckError("That website's security certificate isn't valid.")
        except (socket.timeout, TimeoutError):
            raise CheckError("That website took too long to respond.")
        except OSError:
            raise CheckError("We couldn't connect to that website.")
        finally:
            conn.close()
        ctype = headers.get("content-type", "")
        if want_html and "html" not in ctype.lower():
            raise CheckError("That address didn't return a web page.")
        m = re.search(r"charset=([\w-]+)", ctype)
        try:
            text = body.decode(m.group(1) if m else "utf-8", errors="replace")
        except LookupError:
            text = body.decode("utf-8", errors="replace")
        return url, resp.status, headers, text, int((time.monotonic() - t0) * 1000), hops


class _Page(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title = ""
        self._in = None
        self.metas = []
        self.links = []
        self.h1 = []
        self.imgs = []
        self.jsonld = []
        self.html_lang = ""
        self.text = []
        self.tel = False
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "html":
            self.html_lang = a.get("lang", "")
        elif tag == "title":
            self._in = "title"
        elif tag == "meta":
            self.metas.append(a)
        elif tag == "link":
            self.links.append(a)
        elif tag == "h1":
            self._in = "h1"
            self.h1.append("")
        elif tag == "img":
            self.imgs.append(a)
        elif tag == "script" and "ld+json" in a.get("type", "").lower():
            self._in = "jsonld"
            self.jsonld.append("")
        elif tag in ("script", "style", "noscript"):
            self._skip += 1
        elif tag == "a" and a.get("href", "").lower().startswith("tel:"):
            self.tel = True

    def handle_endtag(self, tag):
        if tag in ("title", "h1") or (tag == "script" and self._in == "jsonld"):
            self._in = None
        elif tag in ("script", "style", "noscript") and self._skip:
            self._skip -= 1

    def handle_data(self, data):
        if self._in == "title":
            self.title += data
        elif self._in == "h1":
            self.h1[-1] += data
        elif self._in == "jsonld":
            self.jsonld[-1] += data
        elif not self._skip:
            self.text.append(data)

    def meta(self, key, attr="name"):
        for m in self.metas:
            if m.get(attr, "").lower() == key:
                return m.get("content", "").strip()
        return None


def _c(cid, label, status, detail, weight=1):
    return {"id": cid, "label": label, "status": status, "detail": detail, "weight": weight}


def analyze(raw_url: str) -> dict:
    url = normalize_url(raw_url)
    final, status, headers, html, ms, hops = fetch(url)
    p = _Page()
    try:
        p.feed(html)
    except Exception:
        pass
    checks = []
    https = final.lower().startswith("https://")
    checks.append(_c("https", "Secure connection (HTTPS)", "pass" if https else "fail",
                     "Your site loads securely." if https else "Your site isn't on HTTPS. Google and browsers flag this.", 2))
    checks.append(_c("status", "Page loads without errors", "pass" if status == 200 else "fail",
                     f"Returned HTTP {status}.", 2))
    speed = "pass" if ms < 1500 else ("warn" if ms < 3500 else "fail")
    checks.append(_c("speed", "Server response time", speed,
                     f"First response in {ms / 1000:.1f}s" + (" (fast)." if speed == "pass" else ". Faster is better for rankings and visitors.")))
    t = " ".join(p.title.split())
    if not t:
        checks.append(_c("title", "Page title", "fail", "No title tag. This is the headline Google shows.", 2))
    else:
        ok = 25 <= len(t) <= 65
        checks.append(_c("title", "Page title", "pass" if ok else "warn",
                         f"\"{t[:90]}\" ({len(t)} characters)" + ("" if ok else ". Aim for 25 to 65 characters."), 2))
    d = p.meta("description")
    if not d:
        checks.append(_c("desc", "Meta description", "fail", "Missing. Google writes its own snippet, often a worse one.", 2))
    else:
        ok = 70 <= len(d) <= 165
        checks.append(_c("desc", "Meta description", "pass" if ok else "warn",
                         f"{len(d)} characters" + ("." if ok else ". Aim for 70 to 165 characters.")))
    h1s = [" ".join(h.split()) for h in p.h1 if h.strip()]
    checks.append(_c("h1", "One clear main heading (H1)",
                     "pass" if len(h1s) == 1 else ("fail" if not h1s else "warn"),
                     (f"\"{h1s[0][:80]}\"" if len(h1s) == 1 else
                      ("No H1 heading found." if not h1s else f"{len(h1s)} H1 headings. One is clearer."))))
    vp = p.meta("viewport")
    checks.append(_c("mobile", "Mobile-friendly viewport", "pass" if vp and "width" in vp else "fail",
                     "Set for phones." if vp else "No viewport tag. The page may render tiny on phones.", 2))
    canon = next((l.get("href") for l in p.links if "canonical" in l.get("rel", "").lower()), None)
    checks.append(_c("canonical", "Canonical URL", "pass" if canon else "warn",
                     "Set." if canon else "Missing. Helps Google pick the right version of the page."))
    robots = (p.meta("robots") or "").lower()
    xrobots = headers.get("x-robots-tag", "").lower()
    noindex = "noindex" in robots or "noindex" in xrobots
    checks.append(_c("indexable", "Allowed in Google", "fail" if noindex else "pass",
                     "This page tells Google NOT to index it (noindex)." if noindex else "No noindex tag.", 3))
    types = set()
    for blob in p.jsonld:
        types.update(re.findall(r'"@type"\s*:\s*"([A-Za-z]+)"', blob))
    local = {"LocalBusiness", "Dentist", "HVACBusiness", "Plumber", "Electrician", "AutoRepair", "LegalService",
             "Attorney", "MedicalBusiness", "HealthAndBeautyBusiness", "RoofingContractor", "HomeAndConstructionBusiness",
             "Restaurant", "Store", "ProfessionalService", "GeneralContractor", "DaySpa", "BeautySalon"}
    if types & local:
        checks.append(_c("schema", "Local business structured data", "pass", "Found: " + ", ".join(sorted(types & local)) + ".", 2))
    elif types:
        checks.append(_c("schema", "Local business structured data", "warn",
                         "Has structured data (" + ", ".join(sorted(types))[:80] + ") but no LocalBusiness type.", 2))
    else:
        checks.append(_c("schema", "Local business structured data", "fail",
                         "None found. This tells Google your business type, hours, and service area.", 2))
    og = p.meta("og:image", "property")
    checks.append(_c("og", "Social share image", "pass" if og else "warn",
                     "Set." if og else "No og:image. Links shared on Facebook/LinkedIn/texts show no picture."))
    no_alt = sum(1 for i in p.imgs if not i.get("alt", "").strip())
    checks.append(_c("alt", "Image descriptions (alt text)",
                     "pass" if no_alt == 0 else ("warn" if no_alt <= 3 else "fail"),
                     f"{len(p.imgs)} images, {no_alt} missing alt text."))
    words = len(re.findall(r"[A-Za-z]{2,}", " ".join(p.text)))
    checks.append(_c("content", "Enough words on the page", "pass" if words >= 300 else "warn",
                     f"About {words} words." + ("" if words >= 300 else " Thin pages struggle to rank.")))
    checks.append(_c("tel", "Tap-to-call phone link", "pass" if p.tel else "warn",
                     "Found." if p.tel else "No tap-to-call link. Mobile visitors want one tap to call."))
    checks.append(_c("lang", "Page language set", "pass" if p.html_lang else "warn",
                     f"lang=\"{p.html_lang}\"" if p.html_lang else "No lang attribute on the page."))
    # sitemap via robots.txt or /sitemap.xml (best effort)
    sm = "warn"
    detail = "No sitemap found. It helps Google find all your pages."
    base = "{0.scheme}://{0.netloc}".format(urlsplit(final))
    try:
        _, st, _, rtxt, _, _ = fetch(base + "/robots.txt", want_html=False)
        if st == 200 and re.search(r"(?im)^\s*sitemap\s*:", rtxt):
            sm, detail = "pass", "Listed in robots.txt."
    except CheckError:
        pass
    if sm != "pass":
        try:
            _, st, _, stxt, _, _ = fetch(base + "/sitemap.xml", want_html=False)
            if st == 200 and ("<urlset" in stxt or "<sitemapindex" in stxt):
                sm, detail = "pass", "Found at /sitemap.xml."
        except CheckError:
            pass
    checks.append(_c("sitemap", "XML sitemap", sm, detail))

    pts = {"pass": 1.0, "warn": 0.5, "fail": 0.0}
    total = sum(c["weight"] for c in checks)
    score = round(100 * sum(pts[c["status"]] * c["weight"] for c in checks) / total)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 55 else "F"
    return {"url": url, "final_url": final, "score": score, "grade": grade,
            "response_ms": ms, "checks": checks}


# ── rate limiting ─────────────────────────────────────────────────────────────
_hits: dict = {}
_lock = threading.Lock()
_slots = threading.BoundedSemaphore(2)   # waitress has 4 threads; forms keep 2


def allow(ip: str, limit=6, window=600) -> bool:
    now = time.time()
    with _lock:
        q = [t for t in _hits.get(ip, []) if now - t < window]
        if len(q) >= limit:
            _hits[ip] = q
            return False
        q.append(now)
        _hits[ip] = q
        if len(_hits) > 5000:
            for k in list(_hits)[:2500]:
                _hits.pop(k, None)
        return True


def run_limited(raw_url: str) -> dict:
    if not _slots.acquire(timeout=1):
        raise CheckError("We're running a lot of checks right now. Try again in a minute.")
    try:
        return analyze(raw_url)
    finally:
        _slots.release()
