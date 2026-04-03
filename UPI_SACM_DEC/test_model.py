import joblib
import re
from urllib.parse import urlparse

# load ML model
model = joblib.load("model.pkl")
vectorizer = joblib.load("vectorizer.pkl")

# ----------------------------
# Psychology & fraud patterns
# ----------------------------
psychology_patterns = {
    "Urgency Pressure": ["urgent", "immediately", "now", "today"],
    "Fear Trigger": ["blocked", "suspended", "deactivated", "restricted"],
    "Authority Impersonation": ["bank", "rbi", "customer care", "support team"],
    "Reward/Lure": ["refund", "prize", "cashback", "reward"],
    "Payment Pressure": ["collect request", "send money", "approve request"]
}

# ----------------------------
# Fraud stage detection
# ----------------------------
fraud_stages = {
    "Trust Building Stage": ["bank", "support", "official"],
    "Fear/Urgency Stage": ["blocked", "urgent", "suspended"],
    "Payment Trigger Stage": ["send money", "approve", "scan", "payment"]
}

# ----------------------------
# Phishing keywords
# ----------------------------
phishing_keywords = [
    "verify", "update", "secure", "login", "account", "bank", "alert"
]

# ----------------------------
# detect psychology tactics
# ----------------------------
def detect_psychology(text):
    text = text.lower()
    detected = []
    for tactic, words in psychology_patterns.items():
        for w in words:
            if w in text:
                detected.append(tactic)
                break
    return detected

# ----------------------------
# detect fraud stage
# ----------------------------
def detect_stage(text):
    text = text.lower()
    stages = []
    for stage, words in fraud_stages.items():
        for w in words:
            if w in text:
                stages.append(stage)
                break
    return stages

# ----------------------------
# phishing link analysis
# ----------------------------
def phishing_score(text):
    urls = re.findall(r'(https?://\S+)', text)
    score = 0
    reasons = []

    for url in urls:
        parsed = urlparse(url)
        domain = parsed.netloc.lower()

        # suspicious keywords in domain
        for word in phishing_keywords:
            if word in domain:
                score += 20
                reasons.append("Suspicious keyword in domain")

        # too long domain
        if len(domain) > 25:
            score += 20
            reasons.append("Unusually long domain")

        # numbers in domain
        if re.search(r'\d', domain):
            score += 15
            reasons.append("Numbers used in domain")

        # uncommon extensions
        if domain.endswith((".xyz", ".top", ".online", ".site")):
            score += 25
            reasons.append("Suspicious domain extension")

        # misspelling tricks
        if "amaz0n" in domain or "paytm-secure" in domain:
            score += 30
            reasons.append("Domain spoofing detected")

    return score, reasons

print("\n🛡️ Fraud Intelligence System Running...\n")

while True:
    msg = input("Enter message: ")

    vect = vectorizer.transform([msg])
    probability = model.predict_proba(vect)[0][1]
    ml_result = model.predict(vect)[0]

    risk_score = int(probability * 100)

    psychology = detect_psychology(msg)
    stages = detect_stage(msg)
    phishing_risk, phishing_reasons = phishing_score(msg)

    final_risk = risk_score + phishing_risk
    if final_risk > 100:
        final_risk = 100

    if ml_result == 1 or psychology or phishing_risk > 0:
        print("\n⚠️ FRAUD WARNING")
        print("Overall Risk Score:", final_risk, "%")

        if psychology:
            print("\nPsychological Tactics Detected:")
            for p in psychology:
                print("✔", p)

        if stages:
            print("\nFraud Stage Identified:")
            for s in stages:
                print("✔", s)

        if phishing_risk > 0:
            print("\nPhishing Risk Score:", phishing_risk, "%")
            for r in phishing_reasons:
                print("✔", r)

        print("\nAdvice:")
        print("• Do NOT approve payment requests")
        print("• Do NOT click suspicious links")
        print("• Verify with bank directly\n")

    else:
        print("\n✅ Safe Message\n")
