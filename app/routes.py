
import logging
import math
import re
from datetime import datetime
from io import BytesIO
from pathlib import Path
from urllib.parse import urlsplit

import joblib
import pandas as pd
from scipy.sparse import hstack
from flask import Blueprint, jsonify, render_template, request, send_file

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import (
    Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
)

from app.database import (
    clear_scan_history,
    get_scan_history,
    get_statistics,
    save_scan,
)

logger = logging.getLogger(__name__)

main = Blueprint("main", __name__)
BASE_DIR = Path(__file__).resolve().parent.parent

MAX_TRANSACTIONS = 50000
MAX_URL_LENGTH = 2048


# -------------------- PHISHING FEATURE EXTRACTION --------------------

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
        "is_ip": int(bool(re.fullmatch(
            r"\d{1,3}(?:\.\d{1,3}){3}", host
        ))),
        "subdomain_count": max(0, len(host.split(".")) - 2),
        "has_at": int("@" in url),
        "has_ip_style": int(bool(re.search(
            r"\d+\.\d+\.\d+\.\d+", host
        ))),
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
    return [
        item[key] if item[key] else "empty"
        for item in items
    ]


# -------------------- MODEL LOADING --------------------

def load_models():
    phishing_path = (
        BASE_DIR / "models" / "phishing" / "phishing_model_v2.pkl"
    )
    fraud_path = (
        BASE_DIR / "models" / "fraud" / "fraud_model.pkl"
    )

    for path in (phishing_path, fraud_path):
        if not path.is_file():
            raise FileNotFoundError(f"Required model not found: {path}")

    phishing_bundle = joblib.load(phishing_path)
    fraud_bundle = joblib.load(fraud_path)

    required_phishing = {
        "model",
        "host_vectorizer",
        "path_vectorizer",
        "query_vectorizer",
        "numeric_vectorizer",
        "numeric_keys",
    }
    required_fraud = {"model", "features"}

    if not isinstance(phishing_bundle, dict):
        raise ValueError("Invalid phishing model bundle.")

    if not isinstance(fraud_bundle, dict):
        raise ValueError("Invalid fraud model bundle.")

    if not required_phishing.issubset(phishing_bundle):
        raise ValueError("Unexpected phishing model format.")

    if not required_fraud.issubset(fraud_bundle):
        raise ValueError("Unexpected fraud model format.")

    phishing_classes = set(
        phishing_bundle["model"].classes_.tolist()
    )
    fraud_classes = set(
        fraud_bundle["model"].classes_.tolist()
    )

    if phishing_classes != {0, 1}:
        raise ValueError("Unexpected phishing model classes.")

    if fraud_classes != {0, 1}:
        raise ValueError("Unexpected fraud model classes.")

    numeric_keys = phishing_bundle["numeric_keys"]
    fraud_features = fraud_bundle["features"]

    if not numeric_keys or not fraud_features:
        raise ValueError("Model feature configuration is empty.")

    threshold = float(fraud_bundle.get("threshold", 0.5))

    if not math.isfinite(threshold) or not 0 <= threshold <= 1:
        raise ValueError("Invalid fraud model threshold.")

    return phishing_bundle, fraud_bundle, threshold


phishing_bundle, fraud_bundle, fraud_threshold = load_models()

phishing_model = phishing_bundle["model"]
host_vectorizer = phishing_bundle["host_vectorizer"]
path_vectorizer = phishing_bundle["path_vectorizer"]
query_vectorizer = phishing_bundle["query_vectorizer"]
numeric_vectorizer = phishing_bundle["numeric_vectorizer"]
numeric_keys = list(phishing_bundle["numeric_keys"])

fraud_model = fraud_bundle["model"]
fraud_features = list(fraud_bundle["features"])


# -------------------- PHISHING PREDICTION --------------------

def predict_phishing(url):
    item = extract_features(url)
    items = [item]

    host_data = host_vectorizer.transform(
        prepare_text(items, "host")
    )
    path_data = path_vectorizer.transform(
        prepare_text(items, "path")
    )
    query_data = query_vectorizer.transform(
        prepare_text(items, "query")
    )

    numeric_data = numeric_vectorizer.transform([
        {key: item[key] for key in numeric_keys}
    ])

    final_data = hstack([
        host_data,
        path_data,
        query_data,
        numeric_data,
    ]).tocsr()

    prediction = int(phishing_model.predict(final_data)[0])
    probabilities = phishing_model.predict_proba(final_data)[0]

    classes = list(phishing_model.classes_)
    phishing_index = classes.index(0)

    phishing_probability = float(
        probabilities[phishing_index]
    )

    result = "PHISHING" if prediction == 0 else "LEGITIMATE"

    return result, phishing_probability


# -------------------- FRAUD MODEL HELPERS --------------------

def get_fraud_probability(features):
    """Return probability for class 1, the fraud class."""
    classes = list(fraud_model.classes_)

    if 1 not in classes:
        raise ValueError("Fraud class is missing from the model.")

    probabilities = fraud_model.predict_proba(features)

    return probabilities[:, classes.index(1)]


def get_fraud_explanations(features):
    """
    Calculate per-row standardized coefficient contributions.

    Positive contributions support class 1 (fraud).
    Negative contributions support class 0 (legitimate).
    These are model explanations, not causal evidence.
    """
    if not hasattr(fraud_model, "named_steps"):
        return None

    scaler = fraud_model.named_steps.get("scaler")
    classifier = fraud_model.named_steps.get("classifier")

    if (
        scaler is None
        or classifier is None
        or not hasattr(classifier, "coef_")
    ):
        return None

    classes = list(classifier.classes_)

    if 1 not in classes or classifier.coef_.shape[0] != 1:
        return None

    coefficients = classifier.coef_[0]

    if len(coefficients) != len(fraud_features):
        return None

    scaled = scaler.transform(features)
    contributions = scaled * coefficients

    return contributions


def build_transaction_explanation(contributions):
    if contributions is None:
        return []

    ranked = sorted(
        zip(fraud_features, contributions),
        key=lambda item: abs(float(item[1])),
        reverse=True,
    )[:3]

    return [
        {
            "feature": str(feature),
            "contribution": round(float(value), 4),
            "direction": (
                "fraud" if value > 0 else "legitimate"
            ),
        }
        for feature, value in ranked
    ]


# -------------------- DASHBOARD --------------------

@main.route("/")
def dashboard():
    return render_template(
        "index.html",
        stats=get_statistics(),
        history=get_scan_history(10),
        model_status={
            "phishing": True,
            "fraud": True,
        },
    )


@main.route("/api/health")
def health():
    return jsonify({
        "status": "ok",
        "models": {
            "phishing": True,
            "fraud": True,
        },
        "phishing_model_version": phishing_bundle.get("version", 2),
        "fraud_model_version": fraud_bundle.get("version", 1),
        "fraud_feature_count": len(fraud_features),
        "fraud_threshold": fraud_threshold,
    })


# -------------------- PHISHING SCAN API --------------------

@main.route("/api/scan", methods=["POST"])
def scan():
    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({"error": "Invalid request data."}), 400

    scan_type = data.get("scan_type", "")
    value = data.get("input_value", data.get("input", ""))

    if (
        not isinstance(scan_type, str)
        or scan_type.lower() != "phishing"
    ):
        return jsonify({
            "error": (
                "This endpoint accepts phishing URL scans. "
                "Use CSV upload for fraud analysis."
            )
        }), 400

    if not isinstance(value, str) or not value.strip():
        return jsonify({"error": "Please enter a URL."}), 400

    value = value.strip()

    if len(value) > MAX_URL_LENGTH:
        return jsonify({
            "error": "URL is too long. Maximum length is 2048 characters."
        }), 400

    try:
        parsed = urlsplit(value)

        if (
            parsed.scheme.lower() not in ("http", "https")
            or not parsed.hostname
            or not parsed.netloc
        ):
            return jsonify({
                "error": (
                    "Enter a complete URL beginning with "
                    "http:// or https://"
                )
            }), 400

        # Accessing port validates malformed port values.
        _ = parsed.port

        result, phishing_probability = predict_phishing(value)

        confidence = (
            phishing_probability
            if result == "PHISHING"
            else 1 - phishing_probability
        ) * 100

        save_scan(
            "phishing",
            value,
            result,
            round(confidence, 2),
        )

        return jsonify({
            "scan_type": "phishing",
            "result": result,
            "confidence": round(confidence, 2),
            "phishing_probability": round(
                phishing_probability * 100, 2
            ),
            "model_version": phishing_bundle.get("version", 2),
            "message": (
                "AI screening result only. This prediction "
                "is not a guarantee of website safety."
            ),
        })

    except ValueError:
        return jsonify({"error": "Invalid URL format."}), 400

    except Exception:
        logger.exception("Phishing URL analysis failed.")
        return jsonify({
            "error": "The URL could not be analyzed by the loaded model."
        }), 500


# -------------------- FRAUD CSV UPLOAD API --------------------

@main.route("/api/fraud/upload", methods=["POST"])
def upload_fraud_csv():
    if "file" not in request.files:
        return jsonify({"error": "Choose a CSV file first."}), 400

    file = request.files["file"]

    if not file.filename:
        return jsonify({"error": "Choose a CSV file first."}), 400

    if Path(file.filename).suffix.lower() != ".csv":
        return jsonify({"error": "Only CSV files are supported."}), 400

    try:
        frame = pd.read_csv(file, nrows=MAX_TRANSACTIONS + 1)

        if frame.empty:
            return jsonify({"error": "The CSV file is empty."}), 400

        if len(frame) > MAX_TRANSACTIONS:
            return jsonify({
                "error": (
                    f"Maximum upload size is "
                    f"{MAX_TRANSACTIONS:,} transactions."
                )
            }), 400

        missing = [
            name for name in fraud_features
            if name not in frame.columns
        ]

        if missing:
            return jsonify({
                "error": (
                    "This model requires the original credit-card "
                    "dataset features. Missing columns: "
                    + ", ".join(missing)
                )
            }), 400

        features = frame[fraud_features].apply(
            pd.to_numeric,
            errors="coerce",
        )

        if features.isna().any().any():
            return jsonify({
                "error": (
                    "Required feature columns contain blank "
                    "or non-numeric values."
                )
            }), 400

        values = features.to_numpy(dtype=float)

        if not all(math.isfinite(float(x)) for x in values.ravel()):
            return jsonify({
                "error": (
                    "The CSV contains infinite or invalid "
                    "numeric values."
                )
            }), 400

        probabilities = get_fraud_probability(features)

        predictions = (
            probabilities >= fraud_threshold
        ).astype(int)

        contributions = get_fraud_explanations(features)
        results = []

        for index, (prediction, probability) in enumerate(
            zip(predictions, probabilities)
        ):
            explanation = (
                build_transaction_explanation(contributions[index])
                if contributions is not None
                else []
            )

            results.append({
                "transaction_number": index + 1,
                "prediction": (
                    "FRAUD"
                    if int(prediction) == 1
                    else "LEGITIMATE"
                ),
                "fraud_probability": round(
                    float(probability) * 100, 2
                ),
                "explanation": explanation,
            })

        total = len(results)
        fraud_count = int(predictions.sum())
        legitimate_count = total - fraud_count

        fraud_percentage = round(
            fraud_count / total * 100, 2
        )

        save_scan(
            "fraud",
            f"CSV batch: {total} transactions",
            f"{fraud_count} potential fraud",
            None,
        )

        return jsonify({
            "message": "Fraud screening completed.",
            "total_transactions": total,
            "fraud_detected": fraud_count,
            "legitimate_transactions": legitimate_count,
            "fraud_percentage": fraud_percentage,
            "transactions": results,
            "explainability_available": contributions is not None,
            "threshold": round(fraud_threshold * 100, 2),
            "disclaimer": (
                "Model output is a screening signal, "
                "not confirmation of fraud."
            ),
        })

    except pd.errors.EmptyDataError:
        return jsonify({"error": "The CSV file is empty."}), 400

    except pd.errors.ParserError:
        return jsonify({
            "error": (
                "Could not read this CSV. Check its delimiter "
                "and formatting."
            )
        }), 400

    except (ValueError, TypeError, KeyError) as error:
        logger.warning("Invalid fraud CSV input: %s", error)
        return jsonify({
            "error": "The CSV contains invalid or incompatible data."
        }), 400

    except Exception:
        logger.exception("Fraud CSV analysis failed.")
        return jsonify({
            "error": (
                "Fraud analysis failed. Check the CSV format "
                "and model files."
            )
        }), 500


# -------------------- HISTORY AND STATISTICS --------------------

@main.route("/api/history")
def history():
    return jsonify([
        dict(row)
        for row in get_scan_history(200)
    ])


@main.route("/api/statistics")
def statistics():
    return jsonify(get_statistics())


@main.route("/api/history/clear", methods=["POST"])
def clear_history():
    clear_scan_history()

    return jsonify({
        "message": "Scan history cleared."
    })


# -------------------- FRAUD PDF REPORT --------------------

@main.route("/api/fraud/report", methods=["POST"])
def fraud_report():
    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({"error": "Invalid report request."}), 400

    transactions = data.get("transactions")

    if not isinstance(transactions, list) or not transactions:
        return jsonify({
            "error": (
                "Analyze a transaction CSV before "
                "generating a report."
            )
        }), 400

    if len(transactions) > MAX_TRANSACTIONS:
        return jsonify({
            "error": "Report contains too many transactions."
        }), 400

    try:
        table_rows = [[
            "Transaction",
            "Prediction",
            "Fraud probability",
            "Risk band",
        ]]

        fraud_count = 0

        for number, item in enumerate(transactions, start=1):
            if not isinstance(item, dict):
                raise ValueError("Invalid transaction entry.")

            probability = float(item["fraud_probability"])
            prediction = item["prediction"]

            if (
                not math.isfinite(probability)
                or not 0 <= probability <= 100
            ):
                raise ValueError("Invalid probability value.")

            if prediction not in ("FRAUD", "LEGITIMATE"):
                raise ValueError("Invalid prediction value.")

            fraud_count += int(prediction == "FRAUD")

            risk = (
                "HIGH" if probability >= 70
                else "MEDIUM" if probability >= 30
                else "LOW"
            )

            table_rows.append([
                str(number),
                prediction,
                f"{probability:.2f}%",
                risk,
            ])

        total = len(transactions)
        buffer = BytesIO()

        doc = SimpleDocTemplate(
            buffer,
            pagesize=A4,
            rightMargin=30,
            leftMargin=30,
            topMargin=35,
            bottomMargin=35,
        )

        styles = getSampleStyleSheet()

        story = [
            Paragraph(
                "CyberShield | Fraud Screening Report",
                styles["Title"],
            ),
            Spacer(1, 8),
            Paragraph(
                "Generated: " + datetime.now().strftime(
                    "%d-%m-%Y %H:%M:%S"
                ),
                styles["Normal"],
            ),
            Spacer(1, 16),
            Paragraph("Summary", styles["Heading2"]),
        ]

        summary = [
            ["Metric", "Value"],
            ["Transactions screened", str(total)],
            ["Predicted fraud", str(fraud_count)],
            ["Predicted legitimate", str(total - fraud_count)],
            [
                "Predicted fraud rate",
                f"{fraud_count / total * 100:.2f}%",
            ],
        ]

        for rows, widths in (
            (summary, [260, 220]),
            (table_rows, [80, 130, 140, 100]),
        ):
            table = Table(
                rows,
                colWidths=widths,
                repeatRows=1,
            )

            table.setStyle(TableStyle([
                (
                    "BACKGROUND",
                    (0, 0),
                    (-1, 0),
                    colors.HexColor("#172554"),
                ),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                (
                    "GRID",
                    (0, 0),
                    (-1, -1),
                    0.4,
                    colors.HexColor("#CBD5E1"),
                ),
                ("PADDING", (0, 0), (-1, -1), 6),
                (
                    "ROWBACKGROUNDS",
                    (0, 1),
                    (-1, -1),
                    [
                        colors.white,
                        colors.HexColor("#F1F5F9"),
                    ],
                ),
            ]))

            story.extend([table, Spacer(1, 14)])

            if rows is summary:
                story.append(
                    Paragraph(
                        "Transaction details",
                        styles["Heading2"],
                    )
                )

        story.append(Paragraph(
            (
                "Disclaimer: AI predictions are screening results, "
                "not confirmed fraud. Risk bands are illustrative "
                "probability categories and are not independently calibrated."
            ),
            styles["Italic"],
        ))

        doc.build(story)
        buffer.seek(0)

        return send_file(
            buffer,
            mimetype="application/pdf",
            as_attachment=True,
            download_name="CyberShield_Security_Report.pdf",
        )

    except (ValueError, TypeError, KeyError) as error:
        return jsonify({
            "error": f"Invalid report data: {error}"
        }), 400

    except Exception:
        logger.exception("Fraud PDF report generation failed.")
        return jsonify({
            "error": "The PDF report could not be generated."
        }), 500


# -------------------- GLOBAL FRAUD EXPLAINABILITY --------------------

@main.route("/api/fraud/explainability")
def fraud_explainability():
    """Return global Logistic Regression feature coefficients."""
    try:
        if not hasattr(fraud_model, "named_steps"):
            return jsonify({
                "error": "Model does not support coefficient explanations."
            }), 400

        classifier = fraud_model.named_steps.get("classifier")

        if classifier is None or not hasattr(classifier, "coef_"):
            return jsonify({
                "error": "Model does not support coefficient explanations."
            }), 400

        classes = list(classifier.classes_)

        if 1 not in classes or classifier.coef_.shape[0] != 1:
            return jsonify({
                "error": "Unsupported model class configuration."
            }), 400

        coefficients = classifier.coef_[0]

        if len(fraud_features) != len(coefficients):
            return jsonify({
                "error": "Feature and coefficient counts do not match."
            }), 500

        ranked = sorted(
            [
                {
                    "feature": str(feature),
                    "coefficient": float(coefficient),
                    "direction": (
                        "fraud"
                        if coefficient > 0
                        else "legitimate"
                    ),
                }
                for feature, coefficient in zip(
                    fraud_features,
                    coefficients,
                )
            ],
            key=lambda item: abs(item["coefficient"]),
            reverse=True,
        )

        return jsonify({
            "model": "Logistic Regression",
            "explanation_type": (
                "Global standardized model coefficients"
            ),
            "features": ranked[:10],
            "disclaimer": (
                "These coefficients describe overall model behavior, "
                "not the reason for an individual transaction prediction."
            ),
        })

    except Exception:
        logger.exception("Fraud explainability request failed.")
        return jsonify({
            "error": "Explainability is currently unavailable."
        }), 500
