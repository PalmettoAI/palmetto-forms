"""Spam filter for palmetto-forms.

Three tiers:
  * base rules  — every client. Each rule is decisive on its own and strict
                  enough that a real local-business lead can't trip it.
  * strict mode — clients with "strict": true in clients.json (PalmettoAI's own
                  site). Adds: signed page-load token (blocks bots that POST
                  straight to /submit), field whitelist, English-only, and a
                  vendor-pitch detector ("we offer…", "I work at…", "quick call?").
                  Goal: only prospective clients asking for something get through.
  * maxx-estimate guard — clients with "guard": "maxx-estimate" (MAXX Pro).
                  Matches the live Free Estimate form (fname/lname/phone/service;
                  email and message optional). Allows Spanish and short notes.
                  Does not use PalmettoAI's token or English-only rules, so the
                  live site keeps working without a matching deploy.
                  Strong evidence is blocked. Weak or uncertain signals are
                  still emailed to the same recipients with a "Possible spam"
                  subject prefix, because Railway logs are not a reliable
                  safety net.

Blocked submissions are logged with their reasons (search "Spam blocked").
Flagged maxx-pro submissions are logged as "Spam flagged" and still delivered.
"""
import hashlib
import hmac
import os
import re
import secrets
import threading
import time
import unicodedata

# ── signed page-load token ────────────────────────────────────────────────────
_SECRET = (
    os.environ.get("FORM_TOKEN_SECRET")
    or hashlib.sha256(("palmetto-forms:" + os.environ.get("RESEND_API_KEY", "")).encode()).hexdigest()
).encode()
TOKEN_MIN_AGE = 3          # seconds a human needs, at least, to fill the form
TOKEN_MAX_AGE = 24 * 3600  # a tab left open overnight still works
_used_tokens = {}
_lock = threading.Lock()


def make_token(now=None):
    payload = f"{int(now or time.time())}.{secrets.token_hex(6)}"
    sig = hmac.new(_SECRET, payload.encode(), hashlib.sha256).hexdigest()[:32]
    return f"{payload}.{sig}"


def token_problem(token, now=None):
    """Return why a token is unacceptable, or None if it is fine (and burn it)."""
    now = now or time.time()
    if not token:
        return "no page token (direct POST)"
    parts = token.split(".")
    if len(parts) != 3:
        return "forged page token"
    ts, nonce, sig = parts
    good = hmac.new(_SECRET, f"{ts}.{nonce}".encode(), hashlib.sha256).hexdigest()[:32]
    if not ts.isdigit() or not hmac.compare_digest(sig, good):
        return "forged page token"
    age = now - int(ts)
    if age < TOKEN_MIN_AGE:
        return f"submitted {age:.0f}s after page load"
    if age > TOKEN_MAX_AGE:
        return "expired page token"
    with _lock:
        for t, exp in list(_used_tokens.items()):
            if exp < now:
                del _used_tokens[t]
        if token in _used_tokens:
            return "reused page token"
        _used_tokens[token] = now + TOKEN_MAX_AGE
    return None


# ── per-IP rate limit ─────────────────────────────────────────────────────────
RATE_LIMIT = 3       # submissions
RATE_WINDOW = 600    # per 10 minutes, per IP
_hits = {}


def rate_limited(ip, now=None):
    if not ip:
        return False
    now = now or time.time()
    with _lock:
        recent = [t for t in _hits.get(ip, []) if now - t < RATE_WINDOW]
        recent.append(now)
        _hits[ip] = recent
        if len(_hits) > 5000:  # keep memory bounded
            for k in list(_hits)[:2500]:
                del _hits[k]
    return len(recent) > RATE_LIMIT


# ── base rules (all clients) ──────────────────────────────────────────────────
URL_RE = re.compile(r"https?://|www\.", re.IGNORECASE)
MARKUP_RE = re.compile(r"\[url=|\[link=|<a\s+href", re.IGNORECASE)
SPAM_PHRASES = [
    # pharma / adult
    "viagra", "cialis", "porn", "escort service", "sex chat", "onlyfans",
    # gambling
    "casino", "online gambling", "betting site",
    # money schemes
    "crypto invest", "bitcoin invest", "binary options", "forex signal",
    "earn money online", "make money online", "make money fast",
    "payday loan", "quick loan", "loan offer",
    # unsolicited seo/marketing pitches (their offer, not a service request)
    "buy backlinks", "backlinks package", "guest post", "cheap seo",
    "monthly seo package", "we can rank your", "rank your website on",
    "first page of google", "increase your website traffic", "dofollow",
    # retail spam
    "wholesale prices", "free shipping", "shop now",
    # bot artifacts
    "telegra.ph", "t.me/", "xevil", "captcha bypass",
]
# Known bot identities. "Robertjak" sends "Hi, I wanted to know your price."
# translated into a random language, ~10x a day, since July 2026.
BOT_NAMES = {"robertjak", "test user", "testuser", "crytohiveskync", "eric jones"}
# The "price" bot's English template, matched against the WHOLE message only, so
# "I wanted to know your price for painting my deck" still gets through.
PRICE_TEMPLATE_RE = re.compile(
    r"^\W*(hi|hello|hey|good (morning|day|afternoon))?\W*i\s+(just\s+)?(want|wanted|would like)\s+to\s+know\s+(your|the)\s+(price|prices|pricing)\W*$",
    re.IGNORECASE,
)
PLACEHOLDER_VALUES = {"test", "testing", "test company", "test message", "asdf", "select your industry"}


def _script_of(ch):
    try:
        return unicodedata.name(ch).split(" ")[0]
    except ValueError:
        return "UNKNOWN"


def non_latin_letters(text):
    """Letters from scripts other than Latin (Cyrillic, Georgian, Armenian, CJK…)."""
    return [c for c in text if c.isalpha() and _script_of(c) != "LATIN"]


def base_reasons(data, fields):
    reasons = []
    if data.get("_honeypot", "").strip():
        reasons.append("honeypot filled")
    text = " ".join(fields.values()).lower()
    name = fields.get("name", "").strip().lower()
    message = fields.get("message", "").strip()

    url_count = len(URL_RE.findall(text))
    if url_count >= 3:
        reasons.append(f"{url_count} links")
    if URL_RE.search(name):
        reasons.append("link in name field")
    if MARKUP_RE.search(text):
        reasons.append("html/bbcode markup")
    foreign = non_latin_letters(text)
    if foreign:
        reasons.append(f"non-latin script ({_script_of(foreign[0]).lower()})")
    hits = [p for p in SPAM_PHRASES if p in text]
    if hits:
        reasons.append("phrases: " + ", ".join(hits[:5]))
    if name in BOT_NAMES:
        reasons.append(f"known bot name '{name}'")
    if PRICE_TEMPLATE_RE.match(message):
        reasons.append("price-bot template")
    if message.lower().strip(" .!") in PLACEHOLDER_VALUES:
        reasons.append("placeholder message")
    return reasons


# ── strict mode (PalmettoAI) ──────────────────────────────────────────────────
# ~700 most common English words + words PAA's real prospects use. A message is
# English if enough of its words are in here.
_EN = """
a about above across act actually add after afternoon again against ago ahead all allow almost
alone along already also although always am among an and another answer any anyone anything
anyway are area around as ask asked asking at available away back bad based basic be because
become been before being believe best better between big bit both bring build building built
business busy but buy by call called calling calls came can cannot cant can't care case cause
certain change cheap check client clients close come comes coming company complete cost costs could
couldnt couple current currently customer customers day days deal dear did didnt different do does
doesnt doing done dont don't down during each early easy either else email emails end enough even
evening ever every everything example expect experience explain fast feel few figure fill find
fine first fix for form forms found free friday from front full get gets getting give go goes going
good got great had happen happy hard has have havent having he hear hello help helpful her here hey
hi high him his hope hoping hour hours house how however i if im i'm in info information interested
into is isnt issue issues it its it's job jobs just keep kind know last late later learn least less
let like likely little live local long look looking lose losing lost lot lots love low made main
make makes making manage many may maybe me mean meet message messages might miss missed missing
monday money month monthly months more morning most much must my myself name near need needed needs
never new next nice night no not nothing now number of off offer office often oh ok okay old on once
one ones online only open or order other others our out over own page part past pay people per
perhaps person phone pick place plan please point possible pretty price prices pricing probably
problem problems process project put question questions quick quickly quote rather re reach read
ready real really reason recently regarding rest right run running said same saturday saw say says
schedule second see seem seems sell send sent service services set setup several she short should
show side similar simple since site small so some someone something sometimes soon sorry sort spend
spent staff start started still stop such sunday support sure system systems take talk team tell
than thank thanks that thats that's the their them then there these they thing things think this
those though thought through thursday time times to today together told too took tool tools top
track tried try trying tuesday turn two type under understand until up update upon us use used
using usual usually very via wait want wanted wants was wasnt way we website websites wednesday
week weekend weekly weeks well went were what whats when where whether which while who whole why
will wish with within without wondering wont work worked working works would wouldnt write year
years yes yet you your yours yourself
ai automate automated automating automation automations app apps appointment appointments assistant
booking bookings bot chatbot crm data dental dentist design developer digital estimate estimates
facebook follow followup follow-up google hvac instagram integrate integration intake invoice invoices
invoicing lead leads listing listings maps marketing office patient patients plumbing practice
ranking rankings receptionist redesign restaurant review reviews roofing salon search seo shop
social software spreadsheet spreadsheets text texts texting traffic voicemail web workflow workflows
law lawyer firm clinic store owner owners hire hiring budget afford affordable built rebuild
""".split()
ENGLISH_WORDS = set(_EN)
WORD_RE = re.compile(r"[a-z]+(?:'[a-z]+)?")


def _is_english_word(w):
    if w in ENGLISH_WORDS:
        return True
    for suffix in ("'s", "s", "es", "ed", "ing", "ly", "er"):
        if w.endswith(suffix) and w[: -len(suffix)] in ENGLISH_WORDS:
            return True
    return False


def english_problem(text):
    """Return why `text` is not plain English, or None."""
    accented = [c for c in text if c.isalpha() and not c.isascii()]
    if accented:
        return f"non-English letters ({''.join(accented[:4])})"
    words = WORD_RE.findall(text.lower())
    if not words:
        return None
    known = sum(1 for w in words if _is_english_word(w))
    if len(words) <= 2:
        ok = known == len(words)           # "SEO help", "pricing?"
    else:
        ok = known >= 2 and known / len(words) >= 0.35
    if not ok:
        return f"not English ({known}/{len(words)} English words)"
    return None


# Things vendors, recruiters and "partners" say and buyers don't.
# weight 3 = decisive on its own; weight 1 = phrases a real lead might also use
# ("I came across your site…"), so it takes four of those to block.
PITCH_PATTERNS = [
    # decisive
    (3, r"\b(agenc(y|ies) like yours|your agency|agency owners?)\b"),
    (3, r"\b(synergy|synergies|partnership opportunit\w*|partner with you|private group|investors?|venture capital|acquire your)\b"),
    (3, r"\b(right person to (talk|speak) (to|with)|decision[- ]makers?)\b"),
    (3, r"\b(would you be open to|open to a (quick|short|brief)|worth a (quick )?(chat|call)|would (that|this) be of interest)\b"),
    (3, r"\b(can i share|i'?d (be glad|love) to (show|share|help you)|start with one small task|free trial of our|demo of our)\b"),
    (3, r"\b(unsubscribe|opt[- ]out|reply stop|not interested\?)\b"),
    (3, r"\b(hire (us|me)|my (rates|portfolio)|our (rates|portfolio)|our clients include)\b"),
    (3, r"\b(book you more|more (clients|customers|leads) for you|get you more (clients|customers|leads)|leads flowing)\b"),
    (3, r"\b(virtual assistants? (services|for hire)|va services|dedicated (developers?|team)|white[- ]?label (partner|services|seo|development))\b"),
    (3, r"\b(sponsored post|press release|advertis(e|ing) (on|with) (your|our))\b"),
    (3, r"\b(for free, would you|if that'?s interesting to you)\b"),
    # weak (a lead could say these too)
    (1, r"\bi work (at|for)\b"),
    (1, r"\breaching out\b"),
    (1, r"\b(came across your|noticed your (website|site|business|company))\b"),
    (1, r"\b(we|i) (offer|provide|specialize)\b"),
    (1, r"\bour (platform|software|product|solution|tool)\b"),
    (1, r"\b(outsourc\w*|offshore|white[- ]?label|affiliate|commission|funding)\b"),
    (1, r"\b(cold email|you guys still do|mind if i)\b"),
    (1, r"\b(quick call|hop on a call|15[- ]?min(ute)?s?|calendly)\b"),
    (1, r"\b(if you'?re interested|let me know if (you'?re|you are) interested|interested in (learning|hearing))\b"),
    (1, r"\b(cheers|best regards|your clients)\b"),
]
PITCH_RES = [(w, re.compile(p, re.IGNORECASE)) for w, p in PITCH_PATTERNS]


def pitch_problem(text):
    strong, weak, hits = 0, 0, []
    for weight, rx in PITCH_RES:
        m = rx.search(text)
        if m:
            if weight >= 3:
                strong += 1
            else:
                weak += 1
            hits.append(m.group(0).strip())
    if strong or weak >= 4:
        return "vendor pitch: " + ", ".join(hits[:4])
    return None


FREE_TEXT_FIELDS = ("message",)


def strict_reasons(data, fields, client):
    reasons = []
    allowed = set(client.get("allowed_fields", [])) | {"client_id", "_redirect", "_honeypot", "_t"}
    if client.get("allowed_fields"):
        extra = sorted(k for k in data if k not in allowed)
        if extra:
            reasons.append("fields not on any form: " + ", ".join(extra[:4]))

    email = fields.get("email", "").strip().lower()
    domain = email.rsplit("@", 1)[-1] if "@" in email else ""
    for own in client.get("own_domains", []):
        if domain == own or domain.endswith("." + own):
            reasons.append(f"spoofed own-domain email ({domain})")

    own_names = [n.lower() for n in client.get("own_names", [])]
    for key in ("business", "business_name", "website"):
        val = re.sub(r"\W+", " ", fields.get(key, "").lower()).strip()
        if val and any(val == re.sub(r"\W+", " ", n).strip() for n in own_names):
            reasons.append(f"our own name in '{key}' field")
        if val in PLACEHOLDER_VALUES:
            reasons.append(f"placeholder in '{key}' field")

    free_text = " ".join(fields.get(k, "") for k in FREE_TEXT_FIELDS).strip()
    if free_text:
        why = english_problem(free_text)
        if why:
            reasons.append(why)
        why = pitch_problem(free_text)
        if why:
            reasons.append(why)
    elif client.get("require_message", False):
        reasons.append("empty message")
    return reasons


# ── maxx-estimate guard (MAXX Pro only) ───────────────────────────────────────
# Live form at maxxprollc.com: fname, lname, phone, service required; email and
# message optional. PalmettoAI strict mode is the wrong fit: the site does not
# send a page token, and homeowners write in Spanish.
#
# Decision thresholds:
#   block  — honeypot, known bot name, price-bot template, link in a name,
#            markup, 3+ links, unambiguous spam phrases, rate limit, or two
#            independent weak signals.
#   flag   — one weak signal. Still emailed with "Possible spam" in the subject.
#   deliver — everything else, including a new service value, a typo email,
#            Spanish, short notes, and landlord/agency wording.
MAXX_FORM_FIELDS = ("fname", "lname", "phone", "service")
# Whole-message "I wanted to know your price" in Latin-script languages the
# Robertjak bot used. A homeowner who adds the actual job still gets through.
MAXX_PRICE_BOT_RE = re.compile(
    r"^\W*(?:"
    r"(?:hi|hello|hey|hola|hallo|hej|hai|bonjour|ciao|olá|ola|goedendag)[,!.\s]*)?"
    r"(?:"
    r"i\s+(?:just\s+)?(?:want|wanted|would like)\s+to\s+know\s+(?:your|the)\s+(?:price|prices|pricing)"
    r"|quer[ií]a\s+saber\s+(?:tu|su|el)\s+precio"
    r"|quer[ií]a\s+saber\s+o\s+seu\s+prezo"
    r"|je\s+voulais\s+(?:conna[iî]tre|savoir)\s+(?:votre|ton)\s+prix"
    r"|ich\s+wollte\s+(?:ihren|deinen|euren)\s+preis\s+(?:wissen|erfahren|kennen)"
    r"|volevo\s+sapere\s+il\s+(?:tuo|vostro)\s+prezzo"
    r"|ik\s+wilde\s+(?:je|uw|jouw)\s+prijs\s+weten"
    r"|jeg\s+[øo]nskede\s+at\s+kende\s+din\s+pris"
    r"|jag\s+ville\s+veta\s+(?:ditt|ert)\s+pris"
    r"|saya\s+ingin\s+tahu\s+harga\s+anda"
    r"|ek\s+wou\s+jou\s+prys\s+ken"
    r")"
    r"\W*$",
    re.IGNORECASE,
)
# Vendor pitches. One match is a weak flag, never a block by itself.
# Left out on purpose because a homeowner, realtor, landlord, or property
# manager could write them: "our agency", "painting leads", bare "proxy",
# "quick call", "I found you on Google".
MAXX_PITCH_RES = [
    re.compile(p, re.IGNORECASE)
    for p in (
        r"\blead generation\b",
        r"\b(?:buy|buying|sell|selling|purchase|purchasing)\s+(?:exclusive\s+)?leads\b",
        r"\b(?:exclusive|qualified)\s+leads\b",
        r"\b(?:get|getting)\s+you\s+more\s+(?:leads|jobs|customers|clients)\b",
        r"\bmore\s+(?:leads|jobs)\s+for\s+(?:you|your)\b",
        r"\b(?:residential|rotating)\s+prox(?:y|ies)\b",
        r"\b(?:buy|buying|sell|selling)\s+prox(?:y|ies)\b",
        r"\bb2b\s+(?:data|database|contacts|leads)\b",
        r"\b(?:email|mailing)\s+lists?\s+for\s+sale\b",
        r"\bseo\s+services\b",
        r"\bour\s+marketing\s+agency\b",
        r"\bweb(?:site)?\s+design\s+services\b",
        r"\bpartnership\s+opportunit",
        r"\bvirtual\s+assistants?\s+(?:services|for hire)\b",
        r"\bwhite[- ]?label\s+(?:seo|marketing|development)\b",
        r"\bguest\s+posts?\b",
        r"\bwe\s+(?:offer|provide|specialize in)\s+(?:seo|marketing|lead generation|web design)",
        r"\bincrease\s+your\s+(?:sales|revenue|bookings)\b",
        r"\b(?:scraped|purchased)\s+(?:data|contacts|emails)\b",
        r"\bonline\s+reputation\s+management\b",
    )
]

# Base-rule reasons that are strong enough to drop a maxx-pro submission.
MAXX_STRONG_BASE_PREFIXES = (
    "honeypot filled",
    "link in name field",
    "html/bbcode markup",
    "price-bot template",
    "phrases:",
    "known bot name",
)
MAXX_WEAK_BASE_PREFIXES = (
    "non-latin script",
    "placeholder message",
)


def _digit_count(text):
    return sum(1 for c in text if c.isdigit())


def maxx_display_name(data, fields=None):
    fields = fields or {}
    fname = (data.get("fname") or fields.get("fname") or "").strip()
    lname = (data.get("lname") or fields.get("lname") or "").strip()
    combined = f"{fname} {lname}".strip()
    return combined or (data.get("name") or fields.get("name") or "").strip()


def maxx_recover_fields(data):
    """Lead fields to keep in the block log so a false positive can be re-sent."""
    keys = ("fname", "lname", "name", "phone", "email", "service", "message")
    return {k: data.get(k, "").strip() for k in keys if str(data.get(k, "")).strip()}


def _maxx_base_bucket(reason):
    if reason.endswith(" links") and reason.split(" ", 1)[0].isdigit():
        return "strong"
    for prefix in MAXX_STRONG_BASE_PREFIXES:
        if reason.startswith(prefix):
            return "strong"
    for prefix in MAXX_WEAK_BASE_PREFIXES:
        if reason.startswith(prefix):
            return "weak"
    return "weak"


def maxx_decision(data, fields, base=None, rate_limited=False):
    """Classify a maxx-pro submission as block, flag, or deliver.

    Unknown service values and imperfect emails are ignored: the form can grow
    new options, email is optional, and the browser accepts addresses such as
    name@domain.
    """
    strong, weak = [], []
    for reason in base or []:
        (strong if _maxx_base_bucket(reason) == "strong" else weak).append(reason)
    if rate_limited:
        strong.append("rate limit (>3 per 10 min from one IP)")

    missing = [k for k in MAXX_FORM_FIELDS if not str(data.get(k, "")).strip()]
    if missing:
        weak.append("missing form fields: " + ", ".join(missing))

    phone = str(data.get("phone", "")).strip()
    if phone and _digit_count(phone) < 7:
        weak.append("phone has too few digits")

    fname = str(data.get("fname", "")).strip()
    lname = str(data.get("lname", "")).strip()
    combined = f"{fname} {lname}".strip()
    for label, value in (("fname", fname), ("lname", lname), ("name", combined)):
        low = value.lower()
        if not value:
            continue
        if URL_RE.search(value):
            strong.append(f"link in {label} field")
        if low in BOT_NAMES:
            strong.append(f"known bot name '{low}'")
        elif low in PLACEHOLDER_VALUES:
            weak.append(f"placeholder in {label} field")

    message = str(data.get("message") or fields.get("message") or "").strip()
    if message:
        if MAXX_PRICE_BOT_RE.match(message):
            strong.append("price-bot template")
        hits = [rx.search(message).group(0) for rx in MAXX_PITCH_RES if rx.search(message)]
        if hits:
            weak.append("vendor pitch: " + ", ".join(hits[:4]))
        if message.lower().strip(" .!") in PLACEHOLDER_VALUES:
            weak.append("placeholder message")

    # Deduplicate while preserving order.
    strong = list(dict.fromkeys(strong))
    weak = list(dict.fromkeys(weak))
    if strong:
        return "block", strong + weak
    if len(weak) >= 2:
        return "block", ["several independent signals"] + weak
    if weak:
        return "flag", weak
    return "deliver", []


def maxx_reasons(data, fields):
    """All maxx-pro signals. Prefer maxx_decision() for block/flag/deliver."""
    action, reasons = maxx_decision(data, fields)
    return reasons if action != "deliver" else []
