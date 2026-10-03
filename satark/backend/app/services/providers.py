"""Provider abstraction. The default provider never sends user content off-device."""
from abc import ABC, abstractmethod
import os
from .language import localized_summary, resolve_language

class AIProvider(ABC):
    name = "base"
    @abstractmethod
    def respond(self, text: str, language: str = "en") -> str: ...

class MockAIProvider(AIProvider):
    name = "deterministic-local"
    def respond(self, text: str, language: str = "en") -> str:
        from .risk import analyze_text, guardrail_response
        blocked = guardrail_response(text, language)
        if blocked: return blocked
        language=resolve_language(language,text)
        result=analyze_text(text,language)
        extra={
            "en":"Do not share OTPs, PINs or passwords. Verify through an official source you find independently.",
            "hi":"OTP, PIN या पासवर्ड साझा न करें। आधिकारिक स्रोत स्वयं खोजकर जाँचें।",
            "hinglish":"OTP, PIN ya password share mat kijiye. Official source khud dhoondh kar verify kijiye.",
            "bn":"OTP, PIN বা পাসওয়ার্ড শেয়ার করবেন না। নিজে খুঁজে পাওয়া সরকারি উৎসে যাচাই করুন।",
            "mr":"OTP, PIN किंवा पासवर्ड शेअर करू नका. अधिकृत स्रोत स्वतः शोधून तपासा.",
            "ta":"OTP, PIN அல்லது கடவுச்சொல்லைப் பகிர வேண்டாம். அதிகாரப்பூர்வ மூலத்தைத் தனியாகத் தேடிச் சரிபார்க்கவும்.",
            "te":"OTP, PIN లేదా పాస్‌వర్డ్ పంచుకోకండి. అధికారిక మూలాన్ని స్వయంగా కనుగొని తనిఖీ చేయండి.",
            "kn":"OTP, PIN ಅಥವಾ ಪಾಸ್‌ವರ್ಡ್ ಹಂಚಬೇಡಿ. ಅಧಿಕೃತ ಮೂಲವನ್ನು ನೀವೇ ಹುಡುಕಿ ಪರಿಶೀಲಿಸಿ.",
            "gu":"OTP, PIN અથવા પાસવર્ડ શેર ન કરો. સત્તાવાર સ્ત્રોત જાતે શોધીને તપાસો.",
            "pa":"OTP, PIN ਜਾਂ ਪਾਸਵਰਡ ਸਾਂਝਾ ਨਾ ਕਰੋ। ਅਧਿਕਾਰਤ ਸਰੋਤ ਖੁਦ ਲੱਭ ਕੇ ਜਾਂਚੋ।",
            "ur":"OTP، PIN یا پاس ورڈ شیئر نہ کریں۔ سرکاری ذریعہ خود تلاش کرکے تصدیق کریں۔",
        }
        return localized_summary(result["language"], result["assessment"]["score"]) + " " + extra.get(result["language"], extra["en"])

class OpenAIProvider(AIProvider):
    name="openai"
    def __init__(self):
        if not os.getenv("SATARK_AI_API_KEY"): raise RuntimeError("SATARK_AI_API_KEY is required for the OpenAI provider.")
    def respond(self,text:str,language:str="en") -> str:
        raise RuntimeError("Remote AI transport is not configured in this local-first build. Select the deterministic local provider.")

class GeminiProvider(OpenAIProvider):
    name="gemini"

class LocalProvider(MockAIProvider):
    name="local"

def get_provider() -> AIProvider:
    choice=os.getenv("SATARK_AI_PROVIDER","mock").lower()
    if choice in {"mock","local","deterministic"}: return LocalProvider()
    if choice=="openai": return OpenAIProvider()
    if choice=="gemini": return GeminiProvider()
    return MockAIProvider()
