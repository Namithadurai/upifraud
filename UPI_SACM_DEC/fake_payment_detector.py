import cv2
import pytesseract
import re
from datetime import datetime

# 🔧 If Tesseract not detected, set path below:
pytesseract.pytesseract.tesseract_cmd = r"C:\Program Files\Tesseract-OCR\tesseract.exe"

print("\n📷 Fake Payment Screenshot Detector\n")

# ================================
# OCR TEXT EXTRACTION
# ================================
def extract_text(image_path):
    img = cv2.imread(image_path)

    if img is None:
        print("❌ Unable to read image")
        return ""

    # improve OCR accuracy
    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
    gray = cv2.threshold(gray, 150, 255, cv2.THRESH_BINARY)[1]

    text = pytesseract.image_to_string(gray)
    return text


# ================================
# DETECTION ENGINE
# ================================
def analyze_payment(text):

    text_lower = text.lower()
    risk = 0
    reasons = []

    # ✔ Payment confirmation
    if any(w in text_lower for w in ["paid", "completed", "successful"]):
        reasons.append("Payment confirmation detected")
    else:
        risk += 25
        reasons.append("Payment confirmation missing")

    # ✔ Amount detection (₹ symbol may be missing)
    if re.search(r'₹?\s?\d{1,6}', text):
        reasons.append("Amount detected")
    else:
        risk += 20
        reasons.append("Amount not detected")

    # ✔ Transaction reference detection
    if any(word in text_lower for word in [
        "upi transaction id",
        "transaction id",
        "google transaction id",
        "utr",
        "reference",
        "rrn",
        "bank ref"
    ]):
        reasons.append("Transaction reference found")
    else:
        risk += 25
        reasons.append("Transaction reference missing")

    # ✔ detect UPI ID
    if re.search(r'[\w\.-]+@[\w]+', text):
        reasons.append("UPI ID detected")
    else:
        risk += 20
        reasons.append("UPI ID missing")

    # ✔ detect payment app / bank
    if any(bank in text_lower for bank in [
        "gpay", "google pay", "phonepe", "paytm", "upi",
        "sbi", "hdfc", "icici", "axis", "canara"
    ]):
        reasons.append("Payment app/bank detected")

    # -------------------------------
    # 🚨 ADVANCED FRAUD DETECTIONS
    # -------------------------------

    # masked recipient
    if "••••" in text or "xxxx" in text_lower:
        risk += 30
        reasons.append("Recipient details masked")

    # hidden recipient pattern
    if re.search(r'\*\*\*\*', text):
        risk += 20
        reasons.append("Hidden recipient details")

    # suspicious merchant identifier
    if re.search(r'\([a-z0-9]{6,}\)', text_lower):
        risk += 25
        reasons.append("Unverified merchant identifier")

    # detect old receipt reuse
    year_match = re.search(r'20\d{2}', text)
    if year_match:
        year = int(year_match.group())
        if year < datetime.now().year - 1:
            risk += 20
            reasons.append("Old receipt reused")

    # detect edited/partial UI text noise
    if "|" in text or "<" in text:
        risk += 10
        reasons.append("Possible screenshot editing artifacts")

    # detect suspicious merchant patterns
    if "google ads" in text_lower:
        risk += 15
        reasons.append("Third-party merchant pattern")

    # -------------------------------
    # FINAL RESULT
    # -------------------------------

    if risk < 30:
        verdict = "LIKELY GENUINE PAYMENT SCREENSHOT"
    elif risk < 60:
        verdict = "SUSPICIOUS PAYMENT SCREENSHOT"
    else:
        verdict = "FAKE / MANIPULATED PAYMENT SCREENSHOT"

    return verdict, risk, reasons


# ================================
# MAIN LOOP
# ================================
while True:
    path = input("Enter screenshot path: ").strip()

    text = extract_text(path)

    if not text:
        continue

    print("\nExtracted Text:\n", text)

    verdict, risk, reasons = analyze_payment(text)

    print("\n==========================")
    if risk < 60:
        print("✅", verdict)
    else:
        print("⚠️", verdict)

    print("Risk Score:", risk, "%\n")
    print("Analysis:")

    for r in reasons:
        print("✔", r)

    print("==========================\n")