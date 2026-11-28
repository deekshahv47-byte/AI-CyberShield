import pandas as pd
import joblib
from pathlib import Path
from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import SGDClassifier
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score

print("Loading dataset...")
df = pd.read_csv("datasets/phishing/phishing.csv")

df = df[["URL", "label"]].dropna()
X = df["URL"].astype(str)
y = df["label"].astype(int)

X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y
)

print("Extracting URL features...")
vectorizer = TfidfVectorizer(
    analyzer="char",
    ngram_range=(3, 5),
    min_df=2,
    max_features=200000,
    sublinear_tf=True,
    dtype="float32"
)

X_train_vec = vectorizer.fit_transform(X_train)
X_test_vec = vectorizer.transform(X_test)

print("Training AI model...")
model = SGDClassifier(
    loss="log_loss",
    max_iter=30,
    class_weight="balanced",
    random_state=42,
    n_jobs=-1
)
model.fit(X_train_vec, y_train)

predictions = model.predict(X_test_vec)

print("\nMODEL EVALUATION")
print("Accuracy:", round(accuracy_score(y_test, predictions) * 100, 2), "%")
print(classification_report(
    y_test, predictions,
    labels=[0, 1],
    target_names=["Phishing", "Legitimate"]
))
print("Confusion Matrix:")
print(confusion_matrix(y_test, predictions, labels=[0, 1]))

Path("models/phishing").mkdir(parents=True, exist_ok=True)
joblib.dump(
    {"vectorizer": vectorizer, "model": model},
    "models/phishing/phishing_model.pkl"
)

print("\nModel saved successfully!")
