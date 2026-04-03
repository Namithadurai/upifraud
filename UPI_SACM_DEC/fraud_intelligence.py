import joblib
import re
from urllib.parse import urlparse

model = joblib.load("model.pkl")
vectorizer = joblib.load("vectorizer.pkl")

# psychology detection
psychology_patterns = {
    "Urgency Pressure": ["urgent", "immediately", "now", "today"],
    "Fear Trigger": ["blocked", "suspended", "restricted"],
    "Authority Impersonation": ["bank", "rbi", "support"],
    "Reward/Lure": ["refund", "prize", "cashback"],
    "Payment Pressure": ["collect request", "send money", "approve request"]
}

brands = ["paytm", "google", "amazon", "sbi", "hdfc", "icici"]

def detect_psychology(text):
    text = text.lower()
    return [t for t,w in psychology_patterns.items() if any(x in text for x in w)]

# ---------------------------
# brand spoof detection
# ---------------------------
def detect_brand_spoof(text):
    text = text.lower()
    spoofed = []

    for brand in brands:
        tricks = [
            brand.replace("o","0"),
            brand.replace("i","1"),
            brand + "secure",
            brand + "-verify",
            brand + "-login",
            brand + "update"
        ]
        for t in tricks:
            if t in text and brand not in text:
                spoofed.append(f"Possible spoof of {brand}")
    return spoofed

# ---------------------------
# detect domain-like patterns
# ---------------------------
def extract_domains(text):
    return re.findall(r'\b[\w\-]+\.(?:com|in|net|org|xyz|top|site|online|club)\b', text.lower())

# ---------------------------
# phishing detection
# ---------------------------
def phishing_score(text):
    urls = re.findall(r'(https?://\S+)', text)
    domains = extract_domains(text)
    score = 0
    reasons = []

    # check full URLs
    for url in urls:
        parsed = urlparse(url)
        domain = parsed.netloc.lower()

        if "@" in url:
            score += 35
            reasons.append("@ redirect trick")

        if domain.count('.') > 3:
            score += 25
            reasons.append("Too many subdomains")

        if domain.endswith((".xyz",".top",".site",".online",".club")):
            score += 25
            reasons.append("Suspicious extension")

        if url.startswith("http://"):
            score += 10
            reasons.append("Unsecured HTTP")

    # check plain domains
    for d in domains:
        if d.endswith((".xyz",".top",".site",".online",".club")):
            score += 25
            reasons.append("Suspicious extension")

        if any(w in d for w in ["verify","secure","login","update","bank"]):
            score += 15
            reasons.append("Suspicious keyword in domain")

        if re.search(r'\d', d):
            score += 10
            reasons.append("Numbers in domain")

    return score, list(set(reasons))

# risk meter
def show_meter(score):
    bars = int(score / 10)
    return "█"*bars + "░"*(10-bars)

print("\n🛡️ Fraud Intelligence System Running...\n")

while True:
    msg = input("Enter message: ")

    vect = vectorizer.transform([msg])
    prob = model.predict_proba(vect)[0][1]

    psychology = detect_psychology(msg)
    spoof = detect_brand_spoof(msg)
    phishing_risk, phishing_reasons = phishing_score(msg)

    risk = int(prob*100) + phishing_risk
    if risk > 100:
        risk = 100

    urgent = any(p in psychology for p in ["Urgency Pressure","Fear Trigger","Payment Pressure"])

    fraud = risk >= 60 or phishing_risk > 0 or urgent or spoof

    if fraud:
        print("\n⚠️ FRAUD WARNING")
        print("Risk Score:", risk, "%")
        print("Risk Meter:", show_meter(risk))

        if psychology:
            print("\nPsychological Tactics:")
            for p in psychology:
                print("✔", p)

        if spoof:
            print("\nBrand Spoof Detection:")
            for s in spoof:
                print("✔", s)

        if phishing_risk:
            print("\nPhishing Indicators:")
            for r in phishing_reasons:
                print("✔", r)

        print("\nAdvice:")
        print("• Do NOT approve payment requests")
        print("• Do NOT click suspicious links")
        print("• Verify using official apps\n")

    else:
        print("\n✅ Safe Message\n")
