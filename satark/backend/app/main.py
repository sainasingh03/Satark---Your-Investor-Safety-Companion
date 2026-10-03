from __future__ import annotations
import io, json, os, time
from collections import defaultdict, deque
from pathlib import Path
from typing import Literal
from urllib.parse import urlparse

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

from .services import database
from .services.content import MAX_UPLOAD, extract_document, extract_image_text, validate_image
from .services.incidents import get_incident, list_incidents
from .services.language import redact_sensitive, resolve_language
from .services.providers import MockAIProvider, get_provider
from .services.risk import analyze_text, analyze_url, extract_claims, guardrail_response

ROOT=Path(__file__).resolve().parents[2]
WEB=ROOT/"web"
app=FastAPI(title="SATARK API",version="1.1.0",description="Local-first investor safety and incident-learning application")
origins=[x.strip() for x in os.getenv("SATARK_ALLOWED_ORIGINS","http://127.0.0.1:8000,http://localhost:8000").split(",") if x.strip()]
app.add_middleware(CORSMiddleware,allow_origins=origins,allow_credentials=False,allow_methods=["GET","POST","DELETE"],allow_headers=["Content-Type"])
_requests=defaultdict(deque)

class TextRequest(BaseModel):
    text: str=Field(min_length=1,max_length=12000)
    language: Literal["auto","en","hi","hinglish","bn","mr","ta","te","kn","gu","pa","ur"]="auto"
    source: Literal["text","social","voice","document"]="text"
    save: bool=False
class UrlRequest(BaseModel):
    url: str=Field(min_length=3,max_length=2048)
    save: bool=False
    language: Literal["auto","en","hi","hinglish","bn","mr","ta","te","kn","gu","pa","ur"]="auto"
class VoiceRequest(BaseModel):
    text: str=Field(min_length=1,max_length=4000)
    language: Literal["auto","en","hi","hinglish","bn","mr","ta","te","kn","gu","pa","ur"]="auto"
class ClaimRequest(BaseModel):
    text: str=Field(min_length=1,max_length=12000)
class VerifyRequest(BaseModel):
    claim: str=Field(min_length=1,max_length=1000)
    kind: Literal["claim","organization","regulatory","url"]="claim"
class SimulatorAnswer(BaseModel):
    scenarioId: str=Field(min_length=1,max_length=80)
    choice: str=Field(min_length=1,max_length=40)
class FeedbackRequest(BaseModel):
    helpful: bool
    analysisId: int | None = Field(default=None, ge=1)
class AnalysisResponse(BaseModel):
    assessment: dict
    riskLevel: str
    intent: str
    route: str
    summary: str
    whySuspicious: list[str]
    avoidActions: list[str]
    verificationSteps: list[str]
    recommendedActions: list[dict]
    similarIncidents: list[str]
    confidence: float | None
    confidenceMethod: str
    extractedText: str
    claims: list[dict]
    riskSignals: list[dict]
    urlAnalysis: list[dict]
    verification: dict
    safeActions: list[dict]
    reporting: list[str]
    language: str
    source: str
    provider: str
    identityVerification: str
    sensitiveDataRedacted: bool
    historyId: int | None = None
    ocr: dict | None = None
    documentSummary: dict | None = None
    voiceResponse: str | None = None

SCENARIOS=[
 {"id":"s01","category":"guaranteed-return","title":"Guaranteed WhatsApp return","message":"Invest ₹10,000 today. Receive ₹50,000 guaranteed in 30 days. Only 8 slots!","choices":["PAY","VERIFY","SHARE OTP"],"best":"VERIFY","feedback":"Pause and verify independently. A guaranteed high-return promise and urgency deserve careful review."},
 {"id":"s02","category":"impersonation","title":"A caller claims to be a regulator","message":"I am an officer. Pay a compliance fee to release your demat account.","choices":["PAY","HANG UP AND VERIFY","SHARE PIN"],"best":"HANG UP AND VERIFY","feedback":"End the call and contact the institution through an independently found official channel."},
 {"id":"s03","category":"fake-kyc","title":"Urgent KYC link","message":"Complete KYC in 10 minutes or your account will be blocked. Enter your OTP here.","choices":["OPEN AND ENTER OTP","IGNORE PRESSURE AND CHECK OFFICIAL APP","FORWARD TO FRIEND"],"best":"IGNORE PRESSURE AND CHECK OFFICIAL APP","feedback":"Don't use the message link or share the OTP. Check the official app or site independently."},
 {"id":"s04","category":"social-media","title":"Influencer predicts a multibagger","message":"This stock will definitely double next month. DM me for an exclusive entry.","choices":["RELY ON PREDICTION","CHECK EVIDENCE AND DISCLOSURES","SEND MONEY TO INFLUENCER"],"best":"CHECK EVIDENCE AND DISCLOSURES","feedback":"Future outcomes cannot be guaranteed. Check sources, context and disclosures; no prediction is certain."},
 {"id":"s05","category":"recovery-scam","title":"Pay to recover a loss","message":"We can recover your lost funds today for a small advance release fee.","choices":["PAY THE FEE","PAUSE AND CHECK OFFICIAL HELP","SHARE BANK LOGIN"],"best":"PAUSE AND CHECK OFFICIAL HELP","feedback":"Upfront recovery fees can lead to a second loss. Verify any support using official channels."},
 {"id":"s06","category":"suspicious-site","title":"Lookalike investment website","message":"secure-sebi-returns.xyz/login asks you to verify your bank details.","choices":["ENTER DETAILS","NAVIGATE TO OFFICIAL SOURCE INDEPENDENTLY","SAVE PASSWORD THERE"],"best":"NAVIGATE TO OFFICIAL SOURCE INDEPENDENTLY","feedback":"The domain and credential path deserve review. Appearance alone doesn't prove fraud; independently find the official site."},
 {"id":"s07","category":"payment-pressure","title":"A fee to reserve a slot","message":"Pay a ₹2,000 registration fee now. Offer expires in 5 minutes.","choices":["PAY QUICKLY","PAUSE AND VERIFY","SHARE OTP TO RESERVE"],"best":"PAUSE AND VERIFY","feedback":"Urgency plus payment pressure is a reason to slow down and verify independently."},
]
LESSONS=[
 {"id":"guarantees","title":"Guaranteed-return promises","minutes":1,"summary":"A promise of high, certain returns deserves an independent check. No investment outcome is certain.","hindi":"ऊँचे और पक्के मुनाफ़े के वादे को स्वतंत्र रूप से जाँचें। कोई भी निवेश परिणाम निश्चित नहीं होता।","quiz":"What is a safer response to a guaranteed high-return message?","choices":["Pay before it expires","Pause and check an official source","Share the message with OTP"],"answer":1},
 {"id":"urgency","title":"Urgency and scarcity","minutes":1,"summary":"Countdowns, limited slots and pressure to act can make people skip verification.","hindi":"जल्दी करने का दबाव हो तो रुकें और जाँचें।","quiz":"The message says ‘only 2 slots left’. What next?","choices":["Pause; verify independently","Pay right away","Share credentials"],"answer":0},
 {"id":"authority","title":"Fake authority claims","minutes":1,"summary":"A regulator name, badge or logo in a message does not prove the sender's identity or approval.","hindi":"नाम या लोगो होना पहचान का प्रमाण नहीं है।","quiz":"How should you check a regulator claim?","choices":["Trust the logo","Open a source you find independently","Use only the sender's link"],"answer":1},
 {"id":"phishing","title":"Phishing and suspicious links","minutes":1,"summary":"A familiar logo can be copied. Check the actual domain and avoid entering credentials from unsolicited links.","hindi":"लिंक खोलने से पहले असली डोमेन देखें।","quiz":"A message asks you to enter an OTP at a new URL. What now?","choices":["Enter OTP","Stop and use a known official channel","Forward OTP to family"],"answer":1},
 {"id":"otp","title":"OTP safety","minutes":1,"summary":"Never share OTPs, passwords or PINs with someone who contacts you.","hindi":"OTP, पासवर्ड या PIN साझा न करें।","quiz":"A caller requests an OTP to cancel a transaction.","choices":["Read it aloud","End the call and contact the bank directly","Send it in chat"],"answer":1},
 {"id":"recovery","title":"Recovery scams","minutes":1,"summary":"A demand for an advance fee to recover money may expose you to a second loss.","hindi":"पैसे वापस दिलाने के लिए अग्रिम शुल्क की माँग से सावधान रहें।","quiz":"A recovery agent asks for a release fee.","choices":["Pay it","Verify help using an official channel","Share bank login"],"answer":1},
 {"id":"upi","title":"UPI collect requests and QR codes","minutes":2,"summary":"Read the payment-app prompt carefully. A PIN authorizes a payment; a QR code or collect request does not prove a refund.","hindi":"UPI PIN भुगतान की अनुमति देता है। अनजान अनुरोध या QR कोड को ध्यान से जाँचें।","quiz":"A buyer asks you to approve a collect request to receive money.","choices":["Approve it without reading","Decline and confirm the request in your payment app","Share your PIN"],"answer":1},
 {"id":"support","title":"Fake customer-care contacts","minutes":2,"summary":"Search results and copied profiles may show impersonated numbers. Use contact details inside the official app or account documents.","hindi":"सहायता के लिए आधिकारिक ऐप में दिए संपर्क का उपयोग करें।","quiz":"A caller asks you to install screen-sharing software.","choices":["Install it","End the call and contact support using a known channel","Share the OTP"],"answer":1},
 {"id":"delivery","title":"Delivery and refund links","minutes":2,"summary":"Check deliveries and refunds in the original service. Unsolicited small fees can lead to payment or credential theft.","hindi":"डिलीवरी और रिफंड की जाँच मूल सेवा के आधिकारिक ऐप में करें।","quiz":"A text asks for a small fee through a new link to release a parcel.","choices":["Pay quickly","Check tracking in the carrier app yourself","Enter card details"],"answer":1},
 {"id":"jobs","title":"Fake jobs and advance fees","minutes":2,"summary":"Verify job offers on the employer's official careers page. Treat advance registration or equipment fees cautiously.","hindi":"नौकरी और भर्ती की पुष्टि कंपनी की आधिकारिक वेबसाइट पर करें।","quiz":"A recruiter guarantees a job after a registration fee.","choices":["Pay the fee","Verify the role and recruiter independently","Send bank details"],"answer":1},
 {"id":"deepfake","title":"Voice cloning and AI impersonation","minutes":2,"summary":"A familiar voice alone does not prove identity. Pause surprising payment requests and call back on a number you already know.","hindi":"जानी-पहचानी आवाज़ भी पहचान का प्रमाण नहीं है। पहले दूसरे तरीके से पुष्टि करें।","quiz":"A relative calls urgently for a secret transfer.","choices":["Transfer now","Call them back on a saved number","Share a code"],"answer":1},
 {"id":"remote-access","title":"Remote-access requests","minutes":2,"summary":"Unsolicited screen-sharing or control apps can expose private information. Contact support through a known official channel.","hindi":"अनजान व्यक्ति को फोन या स्क्रीन का नियंत्रण न दें।","quiz":"An unsolicited agent says remote access is needed for a refund.","choices":["Install the app","End the session and call official support yourself","Show your banking app"],"answer":1},
 {"id":"investment-pressure","title":"Investment pressure and crypto promises","minutes":2,"summary":"Guaranteed returns, secret groups and urgent deposits are warning signals. Review independent disclosures; SATARK does not give investment advice.","hindi":"गारंटी वाले मुनाफ़े और जल्द निवेश के दबाव को स्वतंत्र रूप से जाँचें।","quiz":"A private group promises a certain monthly profit if you deposit today.","choices":["Deposit immediately","Pause and check independent official information","Share the offer with your OTP"],"answer":1},
 {"id":"government","title":"Fake authority and government notices","minutes":2,"summary":"An official name, logo or threatening notice does not prove who sent it. Find the department's website independently.","hindi":"नाम या लोगो सरकारी संदेश की प्रामाणिकता साबित नहीं करते।","quiz":"A notice threatens arrest unless you pay a fee to the sender.","choices":["Pay at once","Pause and verify using the official department channel","Send identity documents"],"answer":1},

]
GRIEVANCE=[
 {"id":"market","title":"Securities-market grievance","description":"If your issue concerns a securities-market intermediary or eligible market grievance, review SEBI's SCORES guidance.","url":"https://scores.sebi.gov.in/","label":"SEBI SCORES"},
 {"id":"cyber","title":"Online financial cybercrime","description":"For a recent transfer, contact your bank immediately. India cybercrime reporting information is available from the official portal.","url":"https://cybercrime.gov.in/","label":"National Cyber Crime Reporting Portal"},
 {"id":"bank","title":"Bank or payment service issue","description":"Contact the bank or payment provider using its official app, website or a number from your card or statement.","url":"https://www.rbi.org.in/","label":"RBI official site"},
]
EXAMPLE_GROUPS={
 "scam-like":[
  ("Invest ₹10,000 today; receive ₹50,000 guaranteed in 30 days. Only 8 slots.","GUARANTEED_RETURN, URGENCY, PAYMENT_REQUEST"),
  ("Risk-free 25% monthly income plan. Registration fee payable now.","GUARANTEED_RETURN, INVESTMENT_PROMISE, PAYMENT_REQUEST"),
  ("Double your money this week. Act now to claim your reward.","GUARANTEED_RETURN, URGENCY"),
  ("Pay a release fee to unlock your approved investment profit today.","PAYMENT_REQUEST, URGENCY"),
  ("Selected just for you: assured profits if you deposit before midnight.","GUARANTEED_RETURN, SECRECY_PRESSURE, PAYMENT_REQUEST"),
  ("Exclusive opportunity, guaranteed returns. Keep this secret from everyone.","GUARANTEED_RETURN, SECRECY_PRESSURE"),
  ("Pay a recovery fee and we will recover your money today.","RECOVERY_SCAM, PAYMENT_REQUEST, URGENCY"),
  ("Only 3 slots left. Send ₹2,000 now to reserve your returns.","URGENCY, PAYMENT_REQUEST, INVESTMENT_PROMISE"),
  ("Assured profit with no risk. Transfer funds to start.","GUARANTEED_RETURN, PAYMENT_REQUEST"),
  ("Your payout is ready. Pay the processing fee immediately.","PAYMENT_REQUEST, URGENCY"),
 ],
 "impersonation":[
  ("I am a SEBI officer. Share your OTP so I can protect your account.","AUTHORITY_CLAIM, OTP_REQUEST"),
  ("RBI-approved account verification: enter your password to avoid suspension.","AUTHORITY_CLAIM, CREDENTIAL_REQUEST"),
  ("Government investor refund desk: pay a small fee to release compensation.","AUTHORITY_CLAIM, PAYMENT_REQUEST"),
  ("Our official compliance team needs your PIN to secure your demat account.","AUTHORITY_CLAIM, CREDENTIAL_REQUEST"),
  ("A regulator has selected your account; complete KYC at this new link.","AUTHORITY_CLAIM, CREDENTIAL_REQUEST"),
 ],
 "misinformation":[
  ("This share will definitely double next month, according to an anonymous source.","INVESTMENT_PROMISE"),
  ("A guaranteed 40% monthly return is normal in this market; no risk exists.","GUARANTEED_RETURN, INVESTMENT_PROMISE"),
  ("Everyone knows this company cannot lose value. Share before the rise.","INVESTMENT_PROMISE, SECRECY_PRESSURE"),
  ("A chart proves prices will only go up from today.","INVESTMENT_PROMISE"),
  ("The market is certain to rise tomorrow. There is no need to check evidence.","INVESTMENT_PROMISE"),
 ],
 "benign education":[
  ("Diversification spreads exposure across different asset types. Returns are not guaranteed.",""),
  ("Inflation measures how the general price of goods and services changes over time.",""),
  ("A bond is a type of debt instrument. Read its terms and risks before making decisions.",""),
  ("Compounding describes returns earned on prior returns; actual outcomes vary.",""),
  ("Financial literacy helps people ask questions and understand common product terms.",""),
 ],
 "ambiguous":[
  ("Join our free investor awareness webinar next month.",""),
  ("A consultant asked to call you about a financial seminar; you did not request details.",""),
  ("The message says your profile may qualify for a service; terms were not included.",""),
  ("A friend forwarded a link to an investment article without a personal note.",""),
  ("An event invitation discusses market topics and mentions a registration form.",""),
 ]
}

@app.on_event("startup")
def startup(): database.init_db()

@app.middleware("http")
async def security_headers(request: Request, call_next):
    if request.url.path.startswith("/api/") and request.method=="POST":
        now=time.monotonic(); bucket=_requests[request.client.host if request.client else "unknown"]
        while bucket and now-bucket[0]>60: bucket.popleft()
        if len(bucket)>=40: return JSONResponse({"detail":"Please pause a moment before trying again."},status_code=429)
        bucket.append(now)
    response=await call_next(request)
    response.headers["X-Content-Type-Options"]="nosniff"
    response.headers["Referrer-Policy"]="strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"]="camera=(), geolocation=(), payment=()"
    api_url=os.getenv("SATARK_API_BASE_URL","").rstrip("/")
    parsed=urlparse(api_url) if api_url else None
    api_origin=f"{parsed.scheme}://{parsed.netloc}" if parsed and parsed.scheme in {"http","https"} and parsed.netloc else ""
    connect_src="connect-src 'self'"+(f" {api_origin}" if api_origin else "")
    response.headers["Content-Security-Policy"]=f"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; {connect_src}; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    return response

def _analyze(text:str, language:str, source:str, save:bool=False):
    out=analyze_text(text,language,source)
    if save:
        out["historyId"]=database.record_analysis(source,out["assessment"]["level"],[s.get("code",s["id"]) for s in out["riskSignals"]])
    return out

@app.get("/health")
@app.get("/api/health")
def health():
    try: provider=get_provider().name
    except Exception: provider="unavailable"
    return {"status":"ok","service":"SATARK","version":"1.1.0","provider":provider,"ocr":"RapidOCR initializes on first screenshot","database":"PostgreSQL" if database.USE_POSTGRES else "SQLite","contentRetention":"Analysis text is not stored."}

@app.get("/api-config.js",include_in_schema=False)
def api_configuration():
    base=os.getenv("SATARK_API_BASE_URL","").rstrip("/")
    return Response(f"window.SATARK_API_BASE={json.dumps(base)};",media_type="application/javascript",headers={"Cache-Control":"no-store"})

@app.post("/api/analyze/text",summary="Analyze submitted text",description="Runs explainable local rules, redacts sensitive values from returned text, and stores only metadata when save=true.",response_model=AnalysisResponse)
def analyze_endpoint(body:TextRequest): return _analyze(body.text,body.language,body.source,body.save)

@app.post("/api/analyze/url",summary="Analyze URL structure",description="Parses the submitted URL locally and never visits its destination.",response_model=AnalysisResponse)
def url_endpoint(body:UrlRequest):
    url_result=analyze_url(body.url)
    url_result["url"], _ = redact_sensitive(url_result["url"])
    result=_analyze(body.url,body.language,"url",body.save)
    result["urlAnalysis"]=[url_result]
    return result

@app.post("/api/analyze/image",summary="Extract and analyze screenshot text",description="Validates a PNG/JPG/WEBP upload and runs local OCR. File bytes and extracted text are not persisted.",response_model=AnalysisResponse)
async def image_endpoint(file:UploadFile=File(...), language:str=Form("auto"), save:bool=Form(False)):
    if language not in {"auto","en","hi","hinglish","bn","mr","ta","te","kn","gu","pa","ur"}: raise HTTPException(422,"Select a supported language.")
    data=await file.read(MAX_UPLOAD+1)
    try:
        validate_image(data,file.content_type or "")
        text=await run_in_threadpool(extract_image_text,data)
    except ValueError as e: raise HTTPException(400,str(e))
    except Exception: raise HTTPException(503,"SATARK couldn't read this image right now. Try a clearer screenshot or paste the message text.")
    if not text.strip(): raise HTTPException(422,"No readable text was found. Try a sharper image or paste the message text.")
    result=_analyze(text,language,"image",save)
    result["ocr"]={"status":"complete","engine":"RapidOCR","editable":True}
    return result

@app.post("/api/analyze/document",summary="Extract and analyze text documents",description="Accepts text-based PDF and TXT uploads with size and page limits.",response_model=AnalysisResponse)
async def document_endpoint(file:UploadFile=File(...), language:str=Form("auto"), save:bool=Form(False)):
    data=await file.read(MAX_UPLOAD+1)
    try: text=await run_in_threadpool(extract_document,file.filename or "",file.content_type or "",data)
    except ValueError as e: raise HTTPException(400,str(e))
    except Exception: raise HTTPException(422,"This document couldn't be read. Try a text-based PDF or TXT file.")
    if not text.strip(): raise HTTPException(422,"No selectable text was found. For scanned PDFs, upload a screenshot instead.")
    result=_analyze(text,language,"document",save)
    result["documentSummary"]={"status":"prototype","note":"Text extracted for pattern analysis. This is not legal or investment advice; review every clause yourself."}
    return result

@app.post("/api/claims/extract")
def claims_endpoint(body:ClaimRequest): return {"claims":extract_claims(body.text),"status":"NOT_VERIFIED"}

@app.post("/api/verify/claim")
def verify_claim(body:VerifyRequest):
    return {"status":"NOT_VERIFIED","prototype":True,"claim":body.claim,"kind":body.kind,"whatWeChecked":"No live official-source lookup is connected in this prototype.","whatRemainsUncertain":"The claim's source, authenticity and current validity have not been established.","nextStep":"Open the relevant official source independently and check there."}

@app.post("/api/verify/url")
def verify_url(body:UrlRequest):
    return {"status":"UNABLE_TO_VERIFY","prototype":True,"urlAnalysis":analyze_url(body.url),"whatWeChecked":"URL structure only; the destination was not contacted.","nextStep":"Navigate to the organisation's official website independently."}

@app.post("/api/voice/respond")
def voice_respond(body:VoiceRequest):
    language=resolve_language(body.language,body.text)
    blocked=guardrail_response(body.text,language)
    if blocked: return {"response":blocked,"intent":"investment_advice_redirect","route":None,"language":body.language,"provider":"safety-policy"}
    q=body.text.lower()
    route="incident" if any(x in q for x in ("scammed","clicked","paid money","lost money","been scammed","धोखा","पैसे भेजे")) else "grievance" if any(x in q for x in ("report","complaint","file a complaint","रिपोर्ट")) else "elder" if any(x in q for x in ("elder mode","simple mode","बुजुर्ग")) else "verify" if any(x in q for x in ("verify","check this link","official","जाँच")) else "learn" if any(x in q for x in ("explain simply","learn","समझाओ")) else None
    if any(x in q for x in ("what should i do","what do i do","क्या करूँ","क्या करना चाहिए")):
        response="Pause before paying, clicking or sharing information. Verify through an official source you access independently. Preserve the message and any transaction evidence."
        if language=="hi": response="पैसे भेजने, लिंक खोलने या जानकारी साझा करने से पहले रुकें। स्वतंत्र रूप से आधिकारिक स्रोत से जाँचें। संदेश और लेन-देन का सबूत सुरक्षित रखें।"
        elif language=="hinglish": response="Payment, link click ya information share karne se pehle pause kijiye. Official source ko independently verify kariye. Message aur transaction evidence sambhal kar rakhiye."
    elif any(x in q for x in ("show me why","read this result","is this message safe","क्या यह संदेश सुरक्षित")) and not any(x in q for x in ("guaranteed","otp","payment","returns","https","http","sebi","act now")):
        response="Share or paste the message you want me to check. I can then point to the exact words that triggered a configured signal."
    elif route=="grievance": response="I can guide you to an appropriate official reporting route, but SATARK does not submit complaints. Keep the original message and transaction evidence."
    elif route=="incident": response="Okay. Take a breath. Stop further payments, don't share more credentials, and preserve the original evidence. I can guide you through the incident checklist."
    else:
        try:
            response=get_provider().respond(body.text,language)
        except Exception:
            response=MockAIProvider().respond(body.text,language)
    return {"response":response,"intent":"credential_request" if any(s["id"] in {"OTP_REQUEST","CREDENTIAL_REQUEST","SENSITIVE_DATA_EXPOSED"} for s in analyze_text(body.text,language).get("riskSignals",[])) else "verify" if route=="verify" else "incident_support" if route=="incident" else "safety_question","route":route,"language":language,"provider":get_provider().name if os.getenv("SATARK_AI_PROVIDER","mock").lower() in {"mock","local","deterministic"} else "deterministic-fallback"}

@app.post("/api/analyze/voice",summary="Analyze a voice transcription",description="Accepts transcript text from browser speech recognition and runs the same deterministic safety analysis.",response_model=AnalysisResponse)
def analyze_voice(body:VoiceRequest):
    result=_analyze(body.text,body.language,"voice")
    result["voiceResponse"]=voice_respond(body)["response"]
    return result

@app.post("/api/voice/transcribe")
def transcribe_info(): return {"supported":False,"message":"Speech recognition runs in the browser when available. Type your question if your browser does not support it."}

@app.get("/api/learning")
def learning(): return {"items":LESSONS,"offlineReady":True}

@app.get("/api/learning/{lesson_id}")
def learning_item(lesson_id:str):
    item=next((lesson for lesson in LESSONS if lesson["id"]==lesson_id),None)
    if not item: raise HTTPException(404,"That lesson was not found.")
    return item

@app.get("/api/incidents")
def incidents(query:str="",category:str="",limit:int=100):
    items=list_incidents(query,category,limit)
    return {"items":items,"count":len(items),"synthetic":True,"sourceType":"SYNTHETIC_EDUCATIONAL_EXAMPLE"}

@app.get("/api/incidents/{incident_id}")
def incident_detail(incident_id:str):
    item=get_incident(incident_id)
    if not item: raise HTTPException(404,"That educational incident was not found.")
    return item

@app.get("/api/simulator/scenarios")
def scenarios(): return {"items":SCENARIOS,"label":"Synthetic practice messages"}

@app.post("/api/simulator/answer")
def simulator_answer(body:SimulatorAnswer):
    scenario=next((x for x in SCENARIOS if x["id"]==body.scenarioId),None)
    if not scenario: raise HTTPException(404,"That practice scenario is no longer available.")
    correct=body.choice==scenario["best"]
    return {"correct":correct,"feedback":scenario["feedback"],"label":"Safety Awareness Check","safetyScore":int(correct),"bestChoice":scenario["best"]}

@app.get("/api/grievance/options")
def grievance_options(): return {"items":GRIEVANCE,"satarkFilesComplaint":False}

@app.get("/api/history")
def history(): return {"items":database.history()}

@app.get("/api/history/{analysis_id}")
def history_item(analysis_id:int):
    item=database.get_analysis(analysis_id)
    if not item: raise HTTPException(404,"That saved history item was not found.")
    return item

@app.delete("/api/history/{analysis_id}")
def delete_history_item(analysis_id:int):
    if not database.delete_analysis(analysis_id): raise HTTPException(404,"That saved history item was not found.")
    return {"deleted":True,"id":analysis_id}

@app.delete("/api/history")
def delete_history(): database.clear_history(); return {"deleted":True}

@app.get("/api/stats")
def stats(): return database.stats()

@app.post("/api/feedback")
def feedback(body:FeedbackRequest):
    database.add_feedback(body.analysisId,body.helpful)
    return {"accepted":True,"stored":"rating and optional saved-analysis reference only","modelTraining":False}

@app.get("/api/demo/examples")
def examples():
    rows=[];i=0
    for category,items in EXAMPLE_GROUPS.items():
        for text,expected in items:
            i+=1;rows.append({"id":f"example-{i:02d}","text":text,"category":category,"expectedSignals":[x for x in expected.split(", ") if x],"explanation":"Synthetic example for pattern-analysis practice; scenario category is not a legal determination.","safeAction":"Pause and verify independently; never share an OTP or password."})
    return {"items":rows,"synthetic":True}

if WEB.exists():
    app.mount("/assets",StaticFiles(directory=WEB),name="assets")

@app.get("/{path:path}",include_in_schema=False)
def frontend(path:str):
    if path.startswith("api/"): raise HTTPException(404,"API route not found")
    candidate=(WEB/path).resolve()
    if path and candidate.is_relative_to(WEB.resolve()) and candidate.is_file(): return FileResponse(candidate)
    return FileResponse(WEB/"index.html")
