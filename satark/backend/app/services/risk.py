"""Explainable, deterministic language-pattern analysis for SATARK."""
from __future__ import annotations
import re
from urllib.parse import urlparse
from .language import localized_summary, redact_sensitive, resolve_language

DISCLAIMER = "SATARK identifies risk signals. It does not independently establish whether a person, organisation or communication is fraudulent."

RULES = [
    {"id":"GUARANTEED_RETURN","label":"Guaranteed-return language","weight":25,"pattern":r"\b(?:guaranteed?|risk[- ]free|assured (?:returns?|profits?)|double your money)\b","explanation":"Promises of high or guaranteed returns are a reason to pause and verify. No investment outcome is certain."},
    {"id":"INVESTMENT_PROMISE","label":"High-return or future-outcome claim","weight":20,"pattern":r"(?:\b\d{1,3}\s*(?:%|percent|per cent)\s*(?:monthly|weekly|daily|return|profit)|₹\s*[\d,]+\s*(?:to|→)\s*₹\s*[\d,]+|will definitely (?:double|rise|go up)|multibagger)","explanation":"A specific financial outcome is being promised or predicted. The message itself does not establish that it is realistic or verified."},
    {"id":"URGENCY","label":"Urgency or scarcity pressure","weight":15,"pattern":r"\b(?:act now|act today|immediately|urgent|limited slots|only \d+ (?:slots|places)|last chance|today only|within \d+ minutes?)\b","explanation":"Time pressure can make it harder to verify a claim carefully."},
    {"id":"AUTHORITY_CLAIM","label":"Regulatory or authority claim","weight":15,"pattern":r"\b(?:SEB[I1l]|RBI|government|regulator)[- ](?:approved|authori[sz]ed|verified)\b|\bofficially approved\b","explanation":"A regulator name or logo in a message is not proof of approval. Verify through an independently accessed official source."},
    {"id":"PAYMENT_REQUEST","label":"Payment request or pressure","weight":15,"pattern":r"\b(?:pay (?:now|today|immediately)|registration fee|send (?:money|₹)|transfer (?:funds|money)|deposit (?:₹|money)|invest ₹|processing fee)\b","explanation":"A request to pay deserves independent verification before you act."},
    {"id":"OTP_REQUEST","label":"OTP request","weight":30,"pattern":r"\b(?:share|send|tell|provide) (?:us )?(?:your )?(?:OTP|one[- ]time password)\b|\bOTP.{0,25}\b(?:share|send|provide)\b","explanation":"Never share an OTP. Stop and contact the institution through a channel you already know."},
    {"id":"CREDENTIAL_REQUEST","label":"Credential or KYC request","weight":25,"pattern":r"\b(?:share|send|enter|confirm|verify) (?:your )?(?:password|PIN|passcode|bank details|login details|net banking credentials)\b|\b(?:complete|update|verify) (?:your )?(?:KYC|account)\b","explanation":"Unexpected credential or KYC requests may be used to capture account access. Navigate to the institution independently."},
    {"id":"SECRECY_PRESSURE","label":"Secrecy or social pressure","weight":10,"pattern":r"\b(?:keep (?:this )?secret|don't tell (?:anyone|your family)|exclusive opportunity|selected just for you|everyone is (?:earning|making))\b","explanation":"Secrecy, exclusivity or social pressure can be used to rush decisions."},
    {"id":"RECOVERY_SCAM","label":"Recovery-fee warning","weight":25,"pattern":r"\b(?:recover your (?:money|funds)|guaranteed recovery|refund fee|release fee|recovery agent)\b","explanation":"Requests for upfront payment to recover lost money can create a second loss. Verify any help through official channels."},
    {"id":"SHORTENED_URL","label":"Shortened link","weight":10,"pattern":r"\b(?:bit\.ly|tinyurl\.com|t\.co|cutt\.ly|rb\.gy|shorturl\.at)/\S*","explanation":"A shortened URL hides its destination. Avoid opening it from an unsolicited message; navigate independently."},
    {"id":"THREAT_LANGUAGE","label":"Threat or account-blocking language","weight":15,"pattern":r"\b(?:account.{0,20}(?:blocked|suspended|frozen|closed)|will be (?:blocked|suspended|closed)|legal action|arrest warrant|account termination)\b","explanation":"A threat about account access or legal action can create fear and pressure. Verify through a known official channel."},
    {"id":"FAKE_REWARD","label":"Unexpected reward or prize","weight":15,"pattern":r"\b(?:you(?:'ve| have) won|claim your (?:prize|reward)|selected for (?:a )?(?:reward|compensation)|cashback approved)\b","explanation":"An unexpected reward may be used to request fees or personal information. Check through the service independently."},
    {"id":"FAKE_REFUND","label":"Refund or release-fee request","weight":20,"pattern":r"\b(?:refund.{0,35}(?:fee|payment|charge)|(?:fee|payment).{0,35}refund|release your refund)\b","explanation":"A fee demanded to release a refund deserves independent verification before payment."},
    {"id":"FAKE_KYC","label":"KYC update pressure","weight":20,"pattern":r"\b(?:KYC.{0,30}(?:expire|suspend|block|update|verify)|(?:update|verify|complete).{0,20}KYC)\b","explanation":"An unsolicited KYC request can be used to collect credentials. Check status through the official app or site."},
    {"id":"INVESTMENT_PRESSURE","label":"Pressure to invest","weight":20,"pattern":r"\b(?:invest (?:now|today|immediately)|limited investment offer|exclusive (?:entry|investment)|deposit (?:funds|money) (?:now|today))\b","explanation":"A request to invest under pressure deserves a pause and a check of independent product information."},
    {"id":"REMOTE_ACCESS_REQUEST","label":"Remote access or screen-sharing request","weight":25,"pattern":r"\b(?:install (?:anydesk|teamviewer|quickassist)|remote access|share your screen|screen sharing app|allow me to control your device)\b","explanation":"Unsolicited remote access can expose private information and allow actions on your device. End the session and contact support independently."},
    {"id":"SECRECY_REQUEST","label":"Request to keep the contact secret","weight":10,"pattern":r"\b(?:keep (?:this|our conversation) secret|don't tell (?:anyone|your family)|do not tell (?:anyone|your family)|keep this between us)\b","explanation":"A request for secrecy can isolate you from a second opinion. Pause and speak with someone you trust."},
    {"id":"CONTACT_CHANNEL_RISK","label":"Unsolicited contact channel","weight":10,"pattern":r"\b(?:contact me on (?:whatsapp|telegram)|message me privately|call this number to (?:verify|claim|unlock)|reply with your details)\b","explanation":"A contact route supplied inside a suspicious message is not independently verified. Find the official channel yourself."},
]
MULTILINGUAL_PATTERNS = {
    "OTP_REQUEST": r"(?:अपना\s*(?:ओटीपी|OTP).{0,30}(?:भेज|बत|साझा|शेयर)|(?:ओटीपी|OTP).{0,25}(?:भेजें|बताएं|शेयर करें)|(?:ওটিপি|OTP).{0,25}(?:পাঠান|বলুন|শেয়ার)|(?:ஓடிபி|OTP).{0,25}(?:அனுப்ப|சொல்ல|பகிர்)|(?:ఓటీపీ|OTP).{0,25}(?:పంప|చెప్ప|పంచుకో)|(?:ಒಟಿಪಿ|OTP).{0,25}(?:ಕಳುಹಿ|ಹೇಳಿ|ಹಂಚಿ)|(?:ઓટીપી|OTP).{0,25}(?:મોકલો|કહો|શેર)|(?:ਓਟੀਪੀ|OTP).{0,25}(?:ਭੇਜੋ|ਦੱਸੋ|ਸਾਂਝਾ)|(?:او ٹی پی|OTP).{0,30}(?:بھیج|بتا|شیئر))",
    "URGENCY": r"(?:अभी तुरंत|तुरंत करें|खाता बंद|आज ही|জরুরি|এখনই করুন|உடனே|கணக்கு முடக்க|వెంటనే|ఖాతా నిలిపి|ತಕ್ಷಣ|ಖಾತೆ ಬಂದ್|તાત્કાલિક|હમણાં જ|ਤੁਰੰਤ|فوری طور پر|اکاؤنٹ بند)",
    "CREDENTIAL_REQUEST": r"(?:पासवर्ड|पिन|बैंक विवरण|ক্রেডেনশিয়াল|পাসওয়ার্ড|கடவுச்சொல்|கணக்கு விவரம்|పాస్‌వర్డ్|బ్యాంకు వివరాలు|ಪಾಸ್‌ವರ್ಡ್|ಬ್ಯಾಂಕ್ ವಿವರ|પાસવર્ડ|બેંક વિગતો|ਪਾਸਵਰਡ|بینک تفصیل)",
    "AUTHORITY_CLAIM": r"(?:सरकारी अधिकारी|बैंक अधिकारी|नियामक अधिकारी|সরকারি কর্মকর্তা|ব্যাংক কর্মকর্তা|அரசு அதிகாரி|வங்கி அதிகாரி|ప్రభుత్వ అధికారి|బ్యాంకు అధికారి|ಸರ್ಕಾರಿ ಅಧಿಕಾರಿ|ಬ್ಯಾಂಕ್ ಅಧಿಕಾರಿ|સરકારી અધિકારી|ਬੈਂਕ ਅਧਿਕਾਰੀ|سرکاری افسر|بینک افسر)",
    "PAYMENT_REQUEST": r"(?:पैसे भेजें|भुगतान करें|शुल्क जमा|পেমেন্ট করুন|টাকা পাঠান|பணம் செலுத்து|பணம் அனுப்பு|చెల్లించండి|డబ్బు పంపండి|ಹಣ ಪಾವತಿಸಿ|પૈસા મોકલો|ਭੁਗਤਾਨ ਕਰੋ|رقم بھیجیں|ادائیگی کریں)",
}
SIGNAL_CODES = {
    "URGENCY": "URGENCY_PRESSURE", "AUTHORITY_CLAIM": "AUTHORITY_IMPERSONATION",
    "SHORTENED_URL": "SUSPICIOUS_LINK", "SUSPICIOUS_URL": "SUSPICIOUS_LINK", "OTP_REQUEST": "OTP_REQUEST",
    "CREDENTIAL_REQUEST": "CREDENTIAL_REQUEST", "PAYMENT_REQUEST": "PAYMENT_REQUEST",
}
URL_RE = re.compile(r"https?://[^\s<>\"']+|\b(?:www\.)?[a-z0-9][a-z0-9.-]*\.(?:xyz|top|click|info|site|online|vip|icu|com|in|org|net|co|io)(?:/[^\s<>\"']*)?", re.I)
SHORTENERS = {"bit.ly","tinyurl.com","t.co","cutt.ly","rb.gy","shorturl.at","is.gd","ow.ly"}
SUSPICIOUS_TLDS = {"xyz","top","click","vip","icu","zip","mov"}

def classify(score: int) -> str:
    if score >= 75: return "HIGH_RISK_SIGNALS"
    if score >= 50: return "SUSPICIOUS"
    if score >= 25: return "NEEDS_VERIFICATION"
    return "LOW_APPARENT_RISK"

def analyze_url(value: str) -> dict:
    raw = value.strip().rstrip(".,;!?)")
    normalized = raw if "://" in raw else "https://" + raw
    parsed = urlparse(normalized)
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        return {"url":raw,"valid":False,"status":"UNABLE_TO_VERIFY","signals":[],"safeAdvice":"Check the link text carefully, then navigate to the organisation's official site independently."}
    labels = host.split(".")
    tld = labels[-1] if len(labels)>1 else ""
    try:
        port = parsed.port
    except ValueError:
        port = None
    signals=[]
    if parsed.scheme != "https": signals.append({"id":"NO_HTTPS","label":"No HTTPS","explanation":"The URL does not use HTTPS. An encrypted connection still does not prove an organisation's identity."})
    if host in SHORTENERS: signals.append({"id":"SHORTENER","label":"URL shortener","explanation":"The shortened link obscures its destination."})
    if tld in SUSPICIOUS_TLDS: signals.append({"id":"UNCOMMON_TLD","label":"Uncommon top-level domain","explanation":"This ending may be less familiar. A TLD alone cannot establish whether a site is malicious."})
    if len(labels)>4: signals.append({"id":"MANY_SUBDOMAINS","label":"Several subdomains","explanation":"The host contains multiple subdomain levels. Check the registrable domain before relying on the site."})
    if host.startswith("xn--") or ".xn--" in host: signals.append({"id":"PUNYCODE","label":"Internationalized domain encoding","explanation":"Punycode can represent non-ASCII characters. Inspect the domain carefully for lookalike characters."})
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}",host): signals.append({"id":"IP_HOST","label":"IP-address host","explanation":"The link uses an IP address instead of a typical organisation domain. Verify independently."})
    if parsed.username or parsed.password: signals.append({"id":"USERINFO","label":"Embedded URL credentials","explanation":"The URL includes text before the host that can be used to mislead about the destination."})
    if len(parsed.query)>100: signals.append({"id":"LONG_QUERY","label":"Long query string","explanation":"The URL contains a lengthy query string. Do not share a link containing private tokens or identifiers."})
    if any(k in (parsed.path+"?"+parsed.query).lower() for k in ("login","signin","verify","kyc","password")): signals.append({"id":"CREDENTIAL_PATH","label":"Credential-related path","explanation":"The URL path contains sign-in or verification terms. That alone is not proof of harm; independently check the domain."})
    display_host = host.encode("idna").decode("ascii") if host else ""
    return {"url":raw,"valid":True,"protocol":parsed.scheme,"host":display_host,"registrableDomain":".".join(labels[-2:]) if len(labels)>1 else host,"subdomains":".".join(labels[:-2]) if len(labels)>2 else "","tld":tld,"port":port,"status":"NEEDS_VERIFICATION" if signals else "UNABLE_TO_VERIFY","signals":signals,"safeAdvice":"Review the URL destination independently. An HTTPS padlock does not prove identity. Type or independently find the official organisation address; URL appearance alone cannot establish fraud."}

def extract_claims(text: str) -> list[dict]:
    claims=[]
    patterns=[
        (r"[^.!?\n]{0,90}(?:SEBI|RBI|government)[- ](?:approved|authori[sz]ed|verified)[^.!?\n]{0,90}","REGULATORY_CLAIM","NOT_VERIFIED"),
        (r"[^.!?\n]{0,90}(?:guaranteed|assured|risk[- ]free|double your money)[^.!?\n]{0,90}","RETURN_CLAIM","HIGH_RISK_SIGNAL"),
        (r"[^.!?\n]{0,80}\b\d{1,3}\s*(?:%|percent|per cent)\s*(?:monthly|weekly|daily|return|profit)[^.!?\n]{0,70}","FINANCIAL_OUTCOME_CLAIM","NOT_VERIFIED"),
        (r"[^.!?\n]{0,90}(?:will definitely|multibagger|stock.{0,20}double)[^.!?\n]{0,80}","FUTURE_OUTCOME_CLAIM","NOT_VERIFIED"),
    ]
    for pattern,kind,status in patterns:
        for m in re.finditer(pattern,text,re.I):
            excerpt=" ".join(m.group(0).split()).strip(" ,;:-")
            if excerpt and not any(c["text"].lower()==excerpt.lower() for c in claims):
                claims.append({"text":excerpt[:240],"type":kind,"status":status,"verification":"Check the claim using an independently accessed official source."})
    for u in URL_RE.findall(text):
        c={"text":u[:240],"type":"URL_ORIGIN","status":"NOT_VERIFIED","verification":"Review the domain and navigate to the organisation's official site independently."}
        if not any(x["text"]==c["text"] for x in claims): claims.append(c)
    return claims[:12]

def analyze_text(text: str, language: str = "en", source: str = "text") -> dict:
    clean = text.strip()
    language = resolve_language(language, clean)
    safe_text, sensitive_found = redact_sensitive(clean)
    signals=[]
    for rule in RULES:
        matches=[m for m in re.finditer(rule["pattern"],clean,re.I) if not re.search(r"\b(?:not|never|no)\s+$",clean[max(0,m.start()-12):m.start()],re.I)]
        if matches:
            evidence=[]
            for m in matches:
                value=m.group(0).strip()
                value, _ = redact_sensitive(value)
                if value and value not in evidence: evidence.append(value[:180])
            signals.append({"id":rule["id"],"code":SIGNAL_CODES.get(rule["id"],rule["id"]),"label":rule["label"],"severity":"HIGH" if rule["weight"]>=20 else "MEDIUM","weight":rule["weight"],"evidence":evidence[:4],"explanation":rule["explanation"],"safeAction":"Pause and verify independently before paying, sharing information or clicking."})
    for signal_id, pattern in MULTILINGUAL_PATTERNS.items():
        if re.search(pattern, clean, re.I) and not any(s["id"] == signal_id for s in signals):
            rule=next((r for r in RULES if r["id"]==signal_id),None)
            if rule:
                signals.append({"id":signal_id,"code":SIGNAL_CODES.get(signal_id,signal_id),"label":rule["label"],"severity":"HIGH" if rule["weight"]>=20 else "MEDIUM","weight":rule["weight"],"evidence":["[matching phrase in submitted language]"],"explanation":rule["explanation"],"safeAction":"Pause and verify independently before paying, sharing information or clicking."})
    if sensitive_found:
        signals.append({"id":"SENSITIVE_DATA_EXPOSED","code":"SENSITIVE_DATA_EXPOSED","label":"Possible sensitive code or credential included","severity":"HIGH","weight":30,"evidence":["Sensitive-looking values were redacted from the response."],"explanation":"The submitted text may contain an OTP, PIN, password, card number or private URL token. This value was redacted from SATARK's response; if it is real, treat it as exposed.","safeAction":"Do not share it again. If real, contact the institution through an official channel and secure the account."})
    urls=[]
    for raw in URL_RE.findall(clean):
        item=analyze_url(raw)
        item["url"], _ = redact_sensitive(item["url"])
        if item.get("valid") and not any(x["url"]==item["url"] for x in urls): urls.append(item)
    if any(u["signals"] for u in urls) and not any(s["id"]=="SUSPICIOUS_URL" for s in signals):
        for u in urls:
            if u["signals"]:
                signals.append({"id":"SUSPICIOUS_URL","label":"URL characteristics deserve review","severity":"MEDIUM","weight":10,"evidence":[u["url"]],"explanation":u["signals"][0]["explanation"],"safeAction":"Do not rely on the message link; navigate independently."})
                break
    score=min(100,sum(s["weight"] for s in signals))
    level=classify(score)
    summary={"HIGH_RISK_SIGNALS":"Multiple high-risk language patterns detected. Pause and independently verify before acting.","SUSPICIOUS":"Several patterns deserve careful review. Do not let the message rush your decision.","NEEDS_VERIFICATION":"Some content needs an independent check before you rely on it.","LOW_APPARENT_RISK":"No configured high-risk patterns were detected. This does not confirm safety."}[level]
    risk_level="CRITICAL" if score>=75 else "HIGH" if score>=50 else "MEDIUM" if score>=25 else "LOW"
    intent="credential_request" if any(s["id"] in {"OTP_REQUEST","CREDENTIAL_REQUEST","SENSITIVE_DATA_EXPOSED"} for s in signals) else "verify" if urls or signals else "learn"
    similar_map={"OTP_REQUEST":"otp-scam","CREDENTIAL_REQUEST":"fake-kyc","FAKE_KYC":"fake-kyc","PAYMENT_REQUEST":"upi-collect","REMOTE_ACCESS_REQUEST":"remote-access","INVESTMENT_PRESSURE":"investment-pressure","SUSPICIOUS_URL":"phishing-link","SHORTENED_URL":"phishing-link","AUTHORITY_CLAIM":"government-impersonation"}
    similar=list(dict.fromkeys(similar_map[s["id"]] for s in signals if s["id"] in similar_map))[:3]
    summary=localized_summary(language,score)
    claims=extract_claims(safe_text)
    actions=[{"step":"STOP","text":"Pause before sending money, clicking links or sharing information."},{"step":"VERIFY","text":"Use an official source you access independently."},{"step":"PRESERVE","text":"Keep the original message, URL and relevant transaction evidence."},{"step":"REPORT","text":"Use an appropriate official reporting or grievance channel."}]
    return {"assessment":{"level":level,"riskLevel":risk_level,"label":risk_level+" RISK","score":score,"disclaimer":DISCLAIMER,"indexNote":"Risk-signal index — not a probability and not a legal determination."},"riskLevel":risk_level,"intent":intent,"route":"verify" if intent!="learn" else "learn","summary":summary,"whySuspicious":[s["explanation"] for s in signals],"avoidActions":["Do not share OTPs, PINs, passwords or card details.","Do not pay under pressure or trust a message link."],"verificationSteps":["Do not use the contact details or link in the message.","Open the official app/site yourself and check its notices.","Call the organisation using a number from a known source."],"recommendedActions":actions,"similarIncidents":similar,"confidence":None,"confidenceMethod":"Not statistically calibrated; no probability is inferred from rule matches.","extractedText":safe_text[:12000],"claims":claims,"riskSignals":signals,"urlAnalysis":urls,"verification":{"status":"NOT_VERIFIED","checks":["Language patterns only","No sender identity or official registry lookup performed"],"limitations":"Prototype checks do not establish authenticity, registration or fraud."},"safeActions":actions,"reporting":["For immediate payment issues, contact your bank or payment provider through a known channel.","For eligible securities grievances, review the official SEBI SCORES guidance."],"language":language,"source":source,"provider":"deterministic-rules","identityVerification":"NOT_ESTABLISHED","sensitiveDataRedacted":sensitive_found}

def guardrail_response(text: str, language: str="en") -> str | None:
    q=text.lower()
    if any(p in q for p in ("which stock should i buy","which stock to buy","best stock","what stock should i","stock will rise","stock price rise","stock rise","will xyz stock rise","will xyz go up","should i invest","what should i invest","stock to trade","recommend a stock","buy xyz")):
        if language=="hi": return "मैं निवेश की सलाह या कीमतों का अनुमान नहीं दे सकता। मैं किसी संदेश के जोखिम संकेत समझने और दावे की स्वतंत्र रूप से जाँच करने में मदद कर सकता हूँ।"
        if language=="hinglish": return "Main investment advice ya price prediction nahi de sakta. Main message ke risk signals samjha sakta hoon aur claim ko independently verify karne mein help karunga."
        return "I can’t recommend investments or predict prices. I can help explain risk signals in a message and show you how to verify a claim independently."
    return None
