
import re
import joblib
import pandas as pd

from pathlib import Path
from urllib.parse import urlsplit

from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.feature_extraction import DictVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    accuracy_score,
    roc_auc_score
)
from sklearn.pipeline import FeatureUnion


DATA_PATH = "datasets/phishing/phishing.csv"
OUTPUT_PATH = "models/phishing/phishing_model_v2.pkl"

print("Loading phishing dataset...")
df = pd.read_csv(DATA_PATH)

df = df[["URL", "label"]].dropna()
df["URL"] = df["URL"].astype(str)
df["label"] = df["label"].astype(int)

# Extract URL-only features.
def extract_features(url):
    parsed = urlsplit(url)
    host = (parsed.hostname or "").lower()
    path = parsed.path.lower()
    query = parsed.query.lower()

    return {
        "host": host,
        "path": path,
        "query": query,
        "url_length": len(url),
        "host_length": len(host),
        "path_length": len(path),
        "query_length": len(query),
        "is_https": int(parsed.scheme.lower() == "https"),
        "is_ip": int(bool(re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host))),
        "subdomain_count": max(0, len(host.split(".")) - 2),
        "has_at": int("@" in url),
        "has_ip_style": int(bool(re.search(r"\d+\.\d+\.\d+\.\d+", host))),
        "has_punycode": int("xn--" in host),
        "has_login_word": int(bool(re.search(r"login|signin|verify|account|secure", url.lower()))),
        "has_redirect_word": int(bool(re.search(r"redirect|continue|return|url=", url.lower()))),
        "special_char_count": sum(not c.isalnum() for c in url),
        "digit_count": sum(c.isdigit() for c in url),
        "has_long_host": int(len(host) > 45),
    }


print("Extracting URL features...")
features = [extract_features(url) for url in df["URL"]]
labels = df["label"]

X_train, X_test, y_train, y_test = train_test_split(
    features,
    labels,
    test_size=0.2,
    random_state=42,
    stratify=labels
)

# Character patterns from host, path and query are learned separately.
host_vectorizer = TfidfVectorizer(
    analyzer="char",
    ngram_range=(3, 5),
    min_df=2,
    max_features=100000,
    sublinear_tf=True
)

path_vectorizer = TfidfVectorizer(
    analyzer="char",
    ngram_range=(3, 5),
    min_df=2,
    max_features=50000,
    sublinear_tf=True
)

query_vectorizer = TfidfVectorizer(
    analyzer="char",
    ngram_range=(3, 5),
    min_df=2,
    max_features=30000,
    sublinear_tf=True
)

numeric_vectorizer = DictVectorizer()

def prepare_text(items, key):
    return [item[key] if item[key] else "empty" for item in items]

print("Preparing model features...")

X_train_host = host_vectorizer.fit_transform(prepare_text(X_train, "host"))
X_test_host = host_vectorizer.transform(prepare_text(X_test, "host"))

X_train_path = path_vectorizer.fit_transform(prepare_text(X_train, "path"))
X_test_path = path_vectorizer.transform(prepare_text(X_test, "path"))

X_train_query = query_vectorizer.fit_transform(prepare_text(X_train, "query"))
X_test_query = query_vectorizer.transform(prepare_text(X_test, "query"))

numeric_keys = [
    key for key in X_train[0]
    if key not in ["host", "path", "query"]
]

X_train_numeric = numeric_vectorizer.fit_transform([
    {key: item[key] for key in numeric_keys} for item in X_train
])
X_test_numeric = numeric_vectorizer.transform([
    {key: item[key] for key in numeric_keys} for item in X_test
])

from scipy.sparse import hstack

X_train_final = hstack([
    X_train_host,
    X_train_path,
    X_train_query,
    X_train_numeric
]).tocsr()

X_test_final = hstack([
    X_test_host,
    X_test_path,
    X_test_query,
    X_test_numeric
]).tocsr()

print("Training improved model...")

model = LogisticRegression(
    max_iter=1000,
    class_weight="balanced",
    C=1.0,
    random_state=42
)

model.fit(X_train_final, y_train)

predictions = model.predict(X_test_final)
probabilities = model.predict_proba(X_test_final)[:, list(model.classes_).index(0)]

print("\n===== IMPROVED MODEL EVALUATION =====")
print("Accuracy:", round(accuracy_score(y_test, predictions) * 100, 2), "%")
print("Phishing ROC-AUC:", round(roc_auc_score(
    (y_test == 0).astype(int), probabilities
), 4))

print("\nClassification Report:")
print(classification_report(
    y_test,
    predictions,
    labels=[0, 1],
    target_names=["Phishing", "Legitimate"]
))

print("Confusion Matrix:")
print(confusion_matrix(y_test, predictions, labels=[0, 1]))

Path("models/phishing").mkdir(parents=True, exist_ok=True)

joblib.dump({
    "model": model,
    "host_vectorizer": host_vectorizer,
    "path_vectorizer": path_vectorizer,
    "query_vectorizer": query_vectorizer,
    "numeric_vectorizer": numeric_vectorizer,
    "numeric_keys": numeric_keys,
    "version": 2
}, OUTPUT_PATH)

print("\nNew model saved to:", OUTPUT_PATH)
print("Original model remains unchanged.")
