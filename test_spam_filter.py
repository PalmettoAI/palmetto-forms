"""Run: python3 test_spam_filter.py  — spam samples are real submissions from the PAA inbox."""
import json
import os
import time

import spam_filter as sf

CLIENTS = {c["id"]: c for c in json.load(open(os.path.join(os.path.dirname(__file__), "clients.json")))}
PAA = CLIENTS["palmetto-ai"]


def reasons(fields, client=PAA, token=True):
    data = dict(fields)
    if token:
        data["_t"] = sf.make_token(time.time() - 30)
    r = sf.base_reasons(data, fields)
    if client.get("strict"):
        if client.get("require_token"):
            why = sf.token_problem(data.get("_t", ""))
            if why:
                r.append(why)
        r += sf.strict_reasons(data, fields, client)
    return r


SPAM = [
    {"name": "Robertjak", "email": "info@bestattungshaus-einert.de", "message": "Aloha, makemake wau eʻike i kāu kumukūʻai."},
    {"name": "Robertjak", "email": "alyssathorne24@gmail.com", "message": "Dia duit, theastaigh uaim do phraghas a fháil."},
    {"name": "Robertjak", "email": "derek@skapetci.com", "message": "Hi, მინდოდა ვიცოდე თქვენი ფასი."},
    {"name": "Robertjak", "email": "ethan.h.lafleur@gmail.com", "message": "Ողջույն, ես ուզում էի իմանալ ձեր գինը."},
    {"name": "Robertjak", "email": "aveyekoha655@gmail.com", "message": "Hi, I wanted to know your price."},
    {"name": "Robertjak", "email": "aveyekoha655@gmail.com", "message": "Ndewo, achọrọ m ịmara ọnụahịa gị."},
    {"name": "Robertjak", "email": "aveyekoha655@gmail.com", "message": "Hæ, ég vildi vita verð þitt."},
    {"name": "Robertjak", "email": "halitaandrew160@gmail.com", "message": "Hallo, ek wou jou prys ken."},
    {"name": "Robertjak", "email": "henrydixon487@gmail.com", "message": "Hai, saya ingin tahu harga Anda."},
    {"name": "Robertjak", "email": "halitaandrew160@gmail.com", "message": "Прывітанне, я хацеў даведацца Ваш прайс."},
    {"name": "Robertjak", "email": "exabanager096@gmail.com", "message": "Hola, quería saber tu precio.."},
    {"name": "Robertjak", "email": "aveyekoha655@gmail.com", "message": "Ola, quería saber o seu prezo."},
    {"name": "Robertjak", "email": "hsilojhonaisy@gmail.com", "message": "Hej, jeg ønskede at kende din pris."},
    {"name": "Test User", "email": "icecozubuke683@gmail.com", "website": "Test Company", "message": "https://example.com"},
    {"name": "Test User", "email": "zalupkinvova42@gmail.com", "business": "Select your industry", "message": "Test"},
    {"name": "Lance", "email": "lance@palmettoaiautomation.com", "business": "Plumbing",
     "message": "Great-Value Bags at Wholesale Prices! Up to 50% OFF + Fast, Free Shipping! Shop Now →"},
    {"name": "Stephen Hughes", "email": "stephen.c.hughes@team.larchmontforum.co", "business": "Palmetto AI Automation",
     "message": "Hey, do you guys still do AI automation? My partner thought of a good idea where we might have a lot of synergy. There is a private group that is opening up some of their regulations to help with some backing of automation companies. Who's the right person to talk to about it? Best, Stephen — New York Savings, NYC (607) 575-9056"},
    {"name": "Megan Draper", "email": "megan.draper@withintrolab.com",
     "message": "Hey team, I'm sure you've tried cold email before and failed. I hear this a lot. If I manage it for you, for free, would you be interested in giving it another shot? I'm the owner of a rapidly growing cold email platform, and we're reaching out to agencies like yours that are the perfect fit. I'll give you a project manager, a whatsapp group with the 3 of us, and we'll get inbound leads flowing for your agency. If that's interesting to you, please reply. Thank you! Megan Draper"},
    {"name": "Lu Ram", "email": "lu@oneclickclaw.com",
     "message": "Hi Deniz, Palmetto AI Automation builds custom automation and SEO systems for small and mid-sized businesses. I work at OneClickClaw. We host managed OpenClaw and Hermes setups with one-click deployment on secure EU VPS servers. You could offer clients ongoing managed hosting for the automation workflows you build, instead of handing them off and stepping away. Can I share a few pointers on managed hosting for the automation workflows Palmetto AI Automation builds? Cheers, Lu Ram, OneClickClaw"},
    {"name": "Nadia Waleed", "email": "nadia@example.com",
     "message": "Hi Palmetto team, Just following up on my note from last week. If extra CRM, automation or GoHighLevel capacity would help, I'd be glad to start with one small task so you can see how I work before committing."},
]

LEADS = [
    {"name": "Sam Rivers", "email": "sam@riversdental.com", "message": "We miss calls after 5pm and patients go to the practice down the street. Can you set up an AI receptionist?"},
    {"name": "José Martínez", "email": "jose@martinezroofing.com", "website": "martinezroofing.com", "message": "Need a new website and help getting on Google Maps. How much does that cost?"},
    {"name": "Karen", "email": "karen.b@gmail.com", "message": "SEO help"},
    {"name": "Tom", "email": "tom@lexhvac.com", "message": "pricing?"},
    {"name": "Bill Owens", "email": "bill@owenslaw.com", "business": "Legal", "message": "I work at a small law firm in Columbia. We need intake forms to go straight into our CRM and text the client back. Can we hop on a call this week?"},
    {"name": "Amy", "email": "amy@coastalsalon.co", "message": "Hi! I came across your site on Google. We're reaching out because our booking is a mess. We offer hair and nail services and want online booking + reminders."},
    {"name": "Dan Price", "email": "dan@priceplumbing.com", "message": "Hi, I wanted to know your price for a website rebuild and some SEO. We're a plumbing company in Lexington."},
    {"name": "Rachel", "email": "rachel@sc-insure.com", "business_name": "Rachel Lee Insurance Agency", "phone": "803-555-0101", "industry": "Insurance", "source": "Free audit page"},
    {"name": "Mike", "email": "mike@mikesbbq.com", "message": "Need Zapier + Square integration for online orders, quote?"},
    {"name": "Lisa", "email": "lisa@greenvillevet.com", "message": "Do you offer chatbots for vet clinics? Please reply with a quote, we'd like to send you our current site."},
    {"name": "Greg", "email": "greg@carolinacpa.com", "message": "We outsource our bookkeeping follow-ups and want to automate the reminder emails instead. Let me know if you're interested in the project."},
]

fails = 0
for s in SPAM:
    r = reasons(s)
    print(("ok   " if r else "MISS ") + f"spam {s['name']:<15} -> {r}")
    fails += not r
for s in LEADS:
    r = reasons(s)
    print(("ok   " if not r else "FP   ") + f"lead {s['name']:<15} -> {r}")
    fails += bool(r)

# token checks
assert sf.token_problem("") == "no page token (direct POST)"
assert "forged" in sf.token_problem("1796900000.abc.deadbeef")
assert "forged" in sf.token_problem("1796900000.deadbeef")
assert "after page load" in sf.token_problem(sf.make_token(time.time() - 1))
t = sf.make_token(time.time() - 20)
assert sf.token_problem(t) is None and "reused" in sf.token_problem(t)
# no-token bot (all Robertjak traffic today) is blocked even with a clean English message
assert "no page token" in " ".join(reasons(LEADS[0], token=False))
# non-strict clients (MAXX/Bernard): no English-only rule, no token, but bots still blocked
maxx = CLIENTS["maxx-pro"]
assert reasons({"name": "Ana", "email": "a@b.com", "message": "Hola, necesito pintar mi casa en Columbia"}, maxx, token=False) == []
assert reasons(SPAM[0], maxx, token=False)
assert reasons(SPAM[3], maxx, token=False)
# rate limit
assert not any(sf.rate_limited("1.2.3.4") for _ in range(3)) and sf.rate_limited("1.2.3.4")

print("\nFAILURES:", fails)
raise SystemExit(1 if fails else 0)
