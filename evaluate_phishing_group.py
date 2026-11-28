import re
import pandas as pd

from urllib.parse import urlsplit
from sklearn.model_selection import GroupShuffleSplit
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.feature_extraction import DictVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    roc_auc_score
)
from scipy.sparse import hstack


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
        "has_login_word": int(bool(re.search(
            r"login|signin|verify|account|secure", url.lower()
        ))),
        "has_redirect_word": int(bool(re.search(
            r"redirect|continue|return|url=", url.lower()
        ))),
        "special_char_count": sum(not c.isalnum() for c in url),
        "digit_count": sum(c.isdigit() for c in url),
        "has_long_host": int(len(host) > 45),
    }


def prepare_text(items, key):
    return [item[key] if item[key] else "empty" for item in items]


print("Loading dataset...")
df = pd.read_csv("datasets/phishing/phishing.csv")
df = df[["URL", "label"]].dropna().copy()
df["URL"] = df["URL"].astype(str)
df["label"] = df["label"].astype(int)

df["host"] = df["URL"].apply(
    lambda u: (urlsplit(u).hostname or "").lower()
)

print("Extracting features...")
features = [extract_features(url) for url in df["URL"]]
labels = df["label"]
groups = df["host"]

print("Creating host-separated split...")
splitter = GroupShuffleSplit(
    n_splits=1, test_size=0.2, random_state=42
)

train_idx, test_idx = next(
    splitter.split(features, labels, groups=groups)
)

X_train = [features[i] for i in train_idx]
X_test = [features[i] for i in test_idx]
y_train = labels.iloc[train_idx]
y_test = labels.iloc[test_idx]

train_hosts = set(groups.iloc[train_idx])
test_hosts = set(groups.iloc[test_idx])

print("Training records:", len(X_train))
print("Testing records:", len(X_test))
print("Overlapping hosts:", len(train_hosts & test_hosts))

print("Preparing vectorizers...")
host_vectorizer = TfidfVectorizer(
    analyzer="char", ngram_range=(3, 5),
    min_df=2, max_features=100000, sublinear_tf=True
)

path_vectorizer = TfidfVectorizer(
    analyzer="char", ngram_range=(3, 5),
    min_df=2, max_features=50000, sublinear_tf=True
)

query_vectorizer = TfidfVectorizer(
    analyzer="char", ngram_range=(3, 5),
    min_df=2, max_features=30000, sublinear_tf=True
)

numeric_vectorizer = DictVectorizer()

X_train_host = host_vectorizer.fit_transform(
    prepare_text(X_train, "host")
)
X_test_host = host_vectorizer.transform(
    prepare_text(X_test, "host")
)

X_train_path = path_vectorizer.fit_transform(
    prepare_text(X_train, "path")
)
X_test_path = path_vectorizer.transform(
    prepare_text(X_test, "path")
)

X_train_query = query_vectorizer.fit_transform(
    prepare_text(X_train, "query")
)
X_test_query = query_vectorizer.transform(
    prepare_text(X_test, "query")
)

numeric_keys = [
    key for key in X_train[0]
    if key not in ["host", "path", "query"]
]

X_train_numeric = numeric_vectorizer.fit_transform([
    {key: item[key] for key in numeric_keys}
    for item in X_train
])

X_test_numeric = numeric_vectorizer.transform([
    {key: item[key] for key in numeric_keys}
    for item in X_test
])

X_train_final = hstack([
    X_train_host, X_train_path,
    X_train_query, X_train_numeric
]).tocsr()

X_test_final = hstack([
    X_test_host, X_test_path,
    X_test_query, X_test_numeric
]).tocsr()

print("Training model on unseen-host split...")
model = LogisticRegression(
    max_iter=1000,
    class_weight="balanced",
    C=1.0,
    random_state=42
)

model.fit(X_train_final, y_train)

predictions = model.predict(X_test_final)
probabilities = model.predict_proba(X_test_final)[
    :, list(model.classes_).index(0)
]

print("\n===== HOST-BASED EVALUATION =====")
print("Accuracy:", round(
    accuracy_score(y_test, predictions) * 100, 2
), "%")

print("Phishing ROC-AUC:", round(
    roc_auc_score((y_test == 0).astype(int), probabilities), 4
))

print("\nClassification Report:")
print(classification_report(
    y_test,
    predictions,
    labels=[0, 1],
    target_names=["Phishing", "Legitimate"]
))

print("Confusion Matrix:")
print(confusion_matrix(y_test, predictions, labels=[0, 1]))

print("\nEvaluation complete.")
print("No existing model or project file was overwritten.")
