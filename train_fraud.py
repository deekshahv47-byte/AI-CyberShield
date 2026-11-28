
import pandas as pd
import joblib
from pathlib import Path

from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.metrics import (
    precision_recall_curve,
    confusion_matrix,
    precision_score,
    recall_score,
    average_precision_score,
    roc_auc_score
)

print("Loading fraud dataset...")
df = pd.read_csv("datasets/fraud/creditcard.csv")

X = df.drop(columns=["Class"])
y = df["Class"]

# Split into training, validation and untouched test data
X_train_val, X_test, y_train_val, y_test = train_test_split(
    X, y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

X_train, X_val, y_train, y_val = train_test_split(
    X_train_val, y_train_val,
    test_size=0.25,
    random_state=43,
    stratify=y_train_val
)

print("Training fraud detection model...")

model = Pipeline([
    ("scaler", StandardScaler()),
    ("classifier", LogisticRegression(
        class_weight="balanced",
        max_iter=1000,
        random_state=42
    ))
])

model.fit(X_train, y_train)

# Select threshold using validation data only
val_prob = model.predict_proba(X_val)[:, 1]

precision, recall, thresholds = precision_recall_curve(
    y_val, val_prob
)

target_precision = 0.50

valid = [
    i for i in range(len(thresholds))
    if precision[i] >= target_precision
]

if not valid:
    raise RuntimeError("Could not find a suitable fraud threshold.")

best = max(valid, key=lambda i: recall[i])
fraud_threshold = float(thresholds[best])

# Evaluate once on untouched test data
test_prob = model.predict_proba(X_test)[:, 1]
predictions = (test_prob >= fraud_threshold).astype(int)

tn, fp, fn, tp = confusion_matrix(
    y_test, predictions, labels=[0, 1]
).ravel()

print("\n===== FRAUD MODEL TEST RESULTS =====")
print("Training rows:", len(X_train))
print("Validation rows:", len(X_val))
print("Untouched test rows:", len(X_test))
print("Selected threshold:", round(fraud_threshold, 5))
print("Precision:", round(precision_score(y_test, predictions), 4))
print("Recall:", round(recall_score(y_test, predictions), 4))
print("False alerts:", fp)
print("Missed fraud:", fn)
print("Fraud detected:", tp)
print("Average Precision:", round(
    average_precision_score(y_test, test_prob), 4
))
print("ROC-AUC:", round(roc_auc_score(y_test, test_prob), 4))

# Save model and its calibrated threshold together
Path("models/fraud").mkdir(parents=True, exist_ok=True)

joblib.dump(
    {
        "model": model,
        "features": list(X.columns),
        "threshold": fraud_threshold,
        "version": 2
    },
    "models/fraud/fraud_model.pkl"
)

print("\nFraud model and calibrated threshold saved successfully!")
