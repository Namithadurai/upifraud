from flask import Flask, render_template, request
import re, cv2, os
import pytesseract
from datetime import datetime

# 🔧 Tesseract path (Windows)
pytesseract.pytesseract.tesseract_cmd = r"C:\Program Files\Tesseract-OCR\tesseract.exe"

app = Flask(__name__)

# =========================
# TRUSTED DOMAINS
# =========================
trusted_domains = [
    "paytm.com","amazon.in","flipkart.com",
    "phonepe.com","onlinesbi.sbi",
    "icicibank.com","hdfcbank.com",
    "axisbank.com"
]

def is_trusted_domain(domain):
    return any(d in domain for d in trusted_domains)

# =========================
# DETECT UPI ID
# =========================
def detect_upi_id(text):
    match = re.search(r'\b[\w.-]+@[\w]+\b', text)
    return match.group(0) if match else None

# =========================
# QR SCANNER
# =========================
def scan_qr_image(path):
    # Load the image
    image = cv2.imread(path)

    # Initialize QR Code detector
    detector = cv2.QRCodeDetector()

    # Detect and decode
    data, bbox, _ = detector.detectAndDecode(image)

    if data:
        return data
    else:
        return None

# =========================
# OCR TEXT EXTRACTION
# =========================
def extract_text_from_image(path):
    img = cv2.imread(path)
    if img is None:
        return ""

    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
    gray = cv2.threshold(gray,150,255,cv2.THRESH_BINARY)[1]

    return pytesseract.image_to_string(gray)

# =========================
# SCREENSHOT FRAUD ANALYSIS
# =========================
def analyze_payment_screenshot(text):

    text_lower = text.lower()
    risk = 0
    reasons = []

    if any(w in text_lower for w in ["paid","completed","successful"]):
        reasons.append("Payment confirmation detected")
    else:
        risk += 25
        reasons.append("Payment confirmation missing")

    if re.search(r'₹?\s?\d{1,6}', text):
        reasons.append("Amount detected")
    else:
        risk += 20
        reasons.append("Amount not detected")

    if any(word in text_lower for word in ["utr","transaction id","reference","rrn"]):
        reasons.append("Transaction reference found")
    else:
        risk += 25
        reasons.append("Transaction reference missing")

    if re.search(r'[\w\.-]+@[\w]+', text):
        reasons.append("UPI ID detected")
    else:
        risk += 20
        reasons.append("UPI ID missing")

    if "|" in text or "<" in text:
        risk += 10
        reasons.append("Possible editing artifacts")

    year_match = re.search(r'20\d{2}', text)
    if year_match:
        year = int(year_match.group())
        if year < datetime.now().year:
            risk += 15
            reasons.append("Old receipt reused")

    if risk < 30:
        verdict = "Likely Genuine"
    elif risk < 60:
        verdict = "Suspicious"
    else:
        verdict = "Fake / Manipulated"

    return verdict, risk, reasons

# =========================
# LINK INTELLIGENCE ENGINE
# =========================
def phishing_score(text):

    score = 0
    reasons = []
    urls = re.findall(r'(https?://\S+)', text.lower())

    redirect_domains = [
        "q.me-qr.com","qrco.de","tinyurl.com",
        "bit.ly","cutt.ly","t.co","goo.gl"
    ]

    for url in urls:
        domain = re.sub(r'https?://', '', url).split('/')[0]

        # trusted → safe
        if is_trusted_domain(domain):
            continue

        # 🚨 redirect link detection
        if any(rd in domain for rd in redirect_domains):
            score += 60
            reasons.append("QR redirect link (hidden destination)")

        # suspicious extensions
        if domain.endswith((".xyz",".top",".site",".online",".ru",".info")):
            score += 30
            reasons.append("Suspicious domain extension")

        # brand spoofing
        brands = ["paytm","gpay","phonepe","amazon","flipkart","sbi","icici","hdfc"]
        for brand in brands:
            if brand in domain and brand not in domain.split('.')[0]:
                score += 40
                reasons.append("Brand spoofing detected")

        # long domain
        if len(domain) > 25:
            score += 20
            reasons.append("Unusually long domain")

        # numbers in domain
        if re.search(r'\d', domain):
            score += 15
            reasons.append("Numbers in domain")

        # phishing style hyphen patterns
        if "-" in domain and any(w in domain for w in ["secure","login","verify","update"]):
            score += 25
            reasons.append("Phishing-style domain pattern")

        # lookalike characters
        if "0" in domain and "o" in domain:
            score += 25
            reasons.append("Lookalike domain characters")

    return score, reasons

# =========================
# RULE-BASED FRAUD DETECTION
# =========================

def classify_url(url):
    # Trusted domains
    trusted_domains = [
        "google.com", "amazon.in", "sbi.co.in"
    ]

    # Suspicious extensions
    suspicious_extensions = [
        ".xyz", ".top", ".online"
    ]

    # Keywords indicating scam
    scam_keywords = [
        "verify", "login", "secure-update"
    ]

    # Check URL against rules
    if any(domain in url for domain in trusted_domains):
        return "SAFE"
    elif any(url.endswith(ext) for ext in suspicious_extensions):
        return "SCAM"
    elif any(keyword in url for keyword in scam_keywords):
        return "SCAM"
    else:
        return "SAFE"

def classify_message(message):
    # Keywords indicating scam
    scam_keywords = [
        "urgent", "blocked", "verify now", "won money", "claim reward"
    ]

    # Check message against rules
    if any(keyword in message.lower() for keyword in scam_keywords):
        return "SCAM"
    else:
        return "SAFE"

# Example usage
if __name__ == "__main__":
    test_url = "https://secure-update.xyz"
    test_message = "Your account is blocked. Verify now!"

    print("URL Classification:", classify_url(test_url))
    print("Message Classification:", classify_message(test_message))

# =========================
# MAIN ROUTE
# =========================
@app.route("/", methods=["GET","POST"])
def home():

    result = None
    risk = 0
    phishing = []
    warnings = []
    qr_data = None
    upi_id = None

    screenshot_result = None
    screenshot_risk = None
    screenshot_reasons = []

    if request.method == "POST":

        msg = request.form.get("message","").strip()

        # TEXT ANALYSIS (20%)
        if msg:
            # vect = vectorizer.transform([msg])
            # risk += int(model.predict_proba(vect)[0][1] * 20)

            upi_id = detect_upi_id(msg)
            if upi_id:
                warnings.append(f"UPI detected: {upi_id}")

            ps, pr = phishing_score(msg)
            risk += ps
            phishing += pr

        # QR UPLOAD
        qrfile = request.files.get("qrfile")
        if qrfile and qrfile.filename != "":
            path = "temp_qr.png"
            qrfile.save(path)

            qr_data = scan_qr_image(path)
            if qr_data:
                ps, pr = phishing_score(qr_data)
                risk += ps
                phishing += pr

            os.remove(path)

        # SCREENSHOT UPLOAD
        ssfile = request.files.get("payment_ss")
        if ssfile and ssfile.filename != "":
            path = "temp_ss.png"
            ssfile.save(path)

            text = extract_text_from_image(path)
            if text:
                verdict, srisk, sreasons = analyze_payment_screenshot(text)
                screenshot_result = verdict
                screenshot_risk = srisk
                screenshot_reasons = sreasons

            os.remove(path)

        # normalize risk
        risk = max(0, min(100, risk))

        # FINAL DECISION
        if risk >= 60:
            result = "Fraud Warning"
        else:
            result = "Safe Message"

    return render_template(
        "index.html",
        result=result,
        risk=risk,
        phishing=phishing,
        warnings=warnings,
        qr_data=qr_data,
        upi_id=upi_id,
        screenshot_result=screenshot_result,
        screenshot_risk=screenshot_risk,
        screenshot_reasons=screenshot_reasons
    )

if __name__ == "__main__":
    app.run(debug=True)