"""Small, auditable multilingual safety primitives (no external translation calls)."""
from __future__ import annotations

import re

SUPPORTED_LANGUAGES = {
    "en": "English", "hi": "Hindi", "hinglish": "Hinglish", "bn": "Bengali",
    "mr": "Marathi", "ta": "Tamil", "te": "Telugu", "kn": "Kannada",
    "gu": "Gujarati", "pa": "Punjabi", "ur": "Urdu",
}

_SCRIPT_RANGES = {
    "bn": (0x0980, 0x09FF), "hi": (0x0900, 0x097F), "ta": (0x0B80, 0x0BFF),
    "te": (0x0C00, 0x0C7F), "kn": (0x0C80, 0x0CFF), "gu": (0x0A80, 0x0AFF),
    "pa": (0x0A00, 0x0A7F), "ur": (0x0600, 0x06FF),
}


def detect_language(text: str) -> str:
    counts = {code: sum(start <= ord(char) <= end for char in text) for code, (start, end) in _SCRIPT_RANGES.items()}
    code, count = max(counts.items(), key=lambda item: item[1])
    if count:
        if code == "hi" and re.search(r"\b(aahe|nahi|mala|tumhi|kay|karaycha)\b", text, re.I):
            return "mr"
        return code
    if re.search(r"\b(kya|hai|nahi|mujhe|aap|kar|bhejo|mat|paise|kyc)\b", text, re.I):
        return "hinglish"
    return "en"


def resolve_language(requested: str, text: str) -> str:
    return detect_language(text) if requested == "auto" else requested if requested in SUPPORTED_LANGUAGES else "en"


_SECRET_PATTERNS = [
    re.compile(r"(?i)\b(?:otp|one[- ]time (?:password|code)|verification code)\s*(?:is|:|=|-)?\s*\d{4,8}\b"),
    re.compile(r"(?i)\b(?:pin|cvv|cvc|security code)\s*(?:is|:|=|-)?\s*\d{3,6}\b"),
    re.compile(r"(?i)\b(?:password|passcode)\s*(?:is|:|=|-)?\s*[^\s,;]{4,}"),
    re.compile(r"(?i)\b(?:पासवर्ड|पिन|ओटीपी)\s*(?:है|:|=|-)?\s*[\w\d@#$%_-]{3,}"),
    re.compile(r"(?i)\b(?:otp|pin|password|passcode)\s*[:=]\s*[^\s,;]{3,}"),
]
_QUERY_SECRET = re.compile(r"(?i)([?&](?:token|auth|session|code|otp|key|password|email|phone)=)[^&#\s]+")


def redact_sensitive(text: str) -> tuple[str, bool]:
    redacted = text
    found = False
    for pattern in _SECRET_PATTERNS:
        redacted, count = pattern.subn(lambda match: re.sub(r"\d", "•", match.group(0)) if any(ch.isdigit() for ch in match.group(0)) else "[sensitive value redacted]", redacted)
        found = found or count > 0
    redacted, count = _QUERY_SECRET.subn(r"\1[redacted]", redacted)
    found = found or count > 0
    # Mask long digit sequences that could be a card/account number.
    def mask_digits(match):
        nonlocal found
        found = True
        return "•" * len(match.group(0))
    redacted = re.sub(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)", mask_digits, redacted)
    return redacted, found


SUMMARY = {
    "en": ("No configured high-risk pattern was found. This does not confirm safety.", "Some content needs an independent check before you rely on it.", "Several patterns deserve careful review. Do not let the message rush your decision.", "Multiple high-risk patterns were detected. Pause and verify independently before acting."),
    "hi": ("पहचाने गए उच्च-जोखिम संकेत नहीं मिले। इससे संदेश सुरक्षित साबित नहीं होता।", "भरोसा करने से पहले कुछ बातों की स्वतंत्र जाँच करें।", "कई संकेतों की सावधानी से जाँच करें। संदेश की जल्दबाज़ी में निर्णय न लें।", "कई उच्च-जोखिम संकेत मिले। कोई कदम उठाने से पहले रुकें और स्वतंत्र रूप से जाँचें।"),
    "hinglish": ("Configured high-risk signal nahi mila. Isse message safe prove nahi hota.", "Bharosa karne se pehle kuch baaton ko independently check kijiye.", "Kai signals ko dhyan se check kijiye. Message ke pressure mein decision mat lijiye.", "Kai high-risk signals mile. Action se pehle rukiye aur independently verify kijiye."),
    "bn": ("চেনা উচ্চ-ঝুঁকির সংকেত মেলেনি। এতে বার্তাটি নিরাপদ প্রমাণ হয় না।", "ভরসা করার আগে কিছু বিষয় স্বাধীনভাবে যাচাই করুন।", "কয়েকটি সংকেত সতর্কভাবে যাচাই করুন। তাড়াহুড়ো করে সিদ্ধান্ত নেবেন না।", "একাধিক উচ্চ-ঝুঁকির সংকেত মিলেছে। কাজ করার আগে থামুন ও স্বাধীনভাবে যাচাই করুন।"),
    "mr": ("ओळखलेले उच्च-जोखीम संकेत आढळले नाहीत. यामुळे संदेश सुरक्षित ठरत नाही.", "विश्वास ठेवण्यापूर्वी काही गोष्टी स्वतंत्रपणे तपासा.", "काही संकेत काळजीपूर्वक तपासा. घाईत निर्णय घेऊ नका.", "अनेक उच्च-जोखीम संकेत आढळले. कृतीपूर्वी थांबा आणि स्वतंत्रपणे तपासा."),
    "ta": ("அறியப்பட்ட அதிக ஆபத்து அறிகுறிகள் இல்லை. இதனால் செய்தி பாதுகாப்பானது என்று உறுதியாகாது.", "நம்புவதற்கு முன் சில தகவல்களைத் தனியாகச் சரிபார்க்கவும்.", "சில அறிகுறிகளை கவனமாகச் சரிபார்க்கவும். அவசரத்தில் முடிவு எடுக்க வேண்டாம்.", "பல அதிக ஆபத்து அறிகுறிகள் உள்ளன. செயல்படும் முன் நிறுத்தி தனியாகச் சரிபார்க்கவும்."),
    "te": ("గుర్తించిన అధిక-ప్రమాద సంకేతాలు లేవు. దాంతో సందేశం సురక్షితం అని నిర్ధారణ కాదు.", "నమ్మే ముందు కొన్ని విషయాలను స్వతంత్రంగా తనిఖీ చేయండి.", "కొన్ని సంకేతాలను జాగ్రత్తగా తనిఖీ చేయండి. తొందరలో నిర్ణయం తీసుకోకండి.", "అనేక అధిక-ప్రమాద సంకేతాలు కనిపించాయి. చర్యకు ముందు ఆగి స్వతంత్రంగా తనిఖీ చేయండి."),
    "kn": ("గಮನಿಸಿದ ಹೆಚ್ಚಿನ ಅಪಾಯದ ಸೂಚನೆಗಳು ಕಾಣಲಿಲ್ಲ. ಇದರಿಂದ ಸಂದೇಶ ಸುರಕ್ಷಿತವೆಂದು ಸಾಬೀತಾಗುವುದಿಲ್ಲ.", "ನಂಬುವ ಮೊದಲು ಕೆಲವು ವಿಷಯಗಳನ್ನು ಸ್ವತಂತ್ರವಾಗಿ ಪರಿಶೀಲಿಸಿ.", "ಕೆಲವು ಸೂಚನೆಗಳನ್ನು ಎಚ್ಚರಿಕೆಯಿಂದ ಪರಿಶೀಲಿಸಿ. ಆತುರದಲ್ಲಿ ನಿರ್ಧಾರ ಮಾಡಬೇಡಿ.", "ಹಲವು ಹೆಚ್ಚಿನ ಅಪಾಯದ ಸೂಚನೆಗಳಿವೆ. ಕ್ರಮ ಕೈಗೊಳ್ಳುವ ಮೊದಲು ನಿಲ್ಲಿಸಿ ಪರಿಶೀಲಿಸಿ."),
    "gu": ("ઓળખાયેલા ઊંચા જોખમના સંકેતો મળ્યા નથી. તેથી સંદેશ સુરક્ષિત સાબિત થતો નથી.", "ભરોસો કરતાં પહેલાં કેટલીક બાબતો સ્વતંત્ર રીતે તપાસો.", "કેટલાક સંકેતો ધ્યાનથી તપાસો. ઉતાવળમાં નિર્ણય ન લો.", "ઘણા ઊંચા જોખમના સંકેતો મળ્યા. પગલું ભરતાં પહેલાં થોભો અને તપાસો."),
    "pa": ("ਪਛਾਣੇ ਉੱਚ-ਖਤਰੇ ਦੇ ਸੰਕੇਤ ਨਹੀਂ ਮਿਲੇ। ਇਸ ਨਾਲ ਸੁਨੇਹਾ ਸੁਰੱਖਿਅਤ ਸਾਬਤ ਨਹੀਂ ਹੁੰਦਾ।", "ਭਰੋਸਾ ਕਰਨ ਤੋਂ ਪਹਿਲਾਂ ਕੁਝ ਗੱਲਾਂ ਦੀ ਸੁਤੰਤਰ ਜਾਂਚ ਕਰੋ।", "ਕਈ ਸੰਕੇਤਾਂ ਦੀ ਧਿਆਨ ਨਾਲ ਜਾਂਚ ਕਰੋ। ਜਲਦੀ ਵਿੱਚ ਫੈਸਲਾ ਨਾ ਕਰੋ।", "ਕਈ ਉੱਚ-ਖਤਰੇ ਦੇ ਸੰਕੇਤ ਮਿਲੇ। ਕਾਰਵਾਈ ਤੋਂ ਪਹਿਲਾਂ ਰੁਕੋ ਅਤੇ ਜਾਂਚੋ।"),
    "ur": ("شناخت شدہ زیادہ خطرے کے اشارے نہیں ملے۔ اس سے پیغام محفوظ ثابت نہیں ہوتا۔", "بھروسا کرنے سے پہلے کچھ باتوں کی آزادانہ تصدیق کریں۔", "کئی اشاروں کو غور سے جانچیں۔ جلدی میں فیصلہ نہ کریں۔", "زیادہ خطرے کے کئی اشارے ملے۔ قدم اٹھانے سے پہلے رکیں اور آزادانہ تصدیق کریں۔"),
}


def localized_summary(language: str, risk_index: int) -> str:
    bucket = 0 if risk_index < 25 else 1 if risk_index < 50 else 2 if risk_index < 75 else 3
    return SUMMARY.get(language, SUMMARY["en"])[bucket]
