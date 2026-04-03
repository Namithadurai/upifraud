import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
import joblib

# -----------------------------
# 1️⃣ Load spam dataset
# -----------------------------
df = pd.read_csv("spam.csv", encoding="latin-1")

# Keep only required columns
df = df[['v1', 'v2']]
df.columns = ['label', 'text']

# Convert labels to numbers
df['label'] = df['label'].map({'ham': 0, 'spam': 1})

# Remove empty rows
df = df.dropna()
df['text'] = df['text'].astype(str)

# -----------------------------
# 2️⃣ Add UPI scam examples
# -----------------------------
upi_scams = [
    ("Update your KYC immediately to avoid account block", 1),
    ("Verify bank account urgently to continue services", 1),
    ("Approve collect request to receive money", 1),
    ("Scan QR code to receive payment", 1),
    ("Your account will be suspended if not updated", 1),
    ("Refund pending verify bank details now", 1),
    ("RBI notice update your account today", 1),
    ("Click link to unblock your bank account", 1)
]

upi_df = pd.DataFrame(upi_scams, columns=["text", "label"])

# Combine dataset + UPI samples
df = pd.concat([df, upi_df], ignore_index=True)

# -----------------------------
# 3️⃣ Convert text into numbers
# -----------------------------
vectorizer = TfidfVectorizer(ngram_range=(1,2), stop_words='english')

X = vectorizer.fit_transform(df['text'])

# -----------------------------
# 4️⃣ Train ML model
# -----------------------------
model = LogisticRegression(max_iter=1000, class_weight='balanced')

model.fit(X, df['label'])

# -----------------------------
# 5️⃣ Save model & vectorizer
# -----------------------------
joblib.dump(model, "model.pkl")
joblib.dump(vectorizer, "vectorizer.pkl")

print("✅ Model trained with dataset + UPI scam patterns!")
