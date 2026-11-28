# 🛡️ AI CyberShield
### AI-Powered Phishing Detection & Credit Card Fraud Analysis

AI CyberShield is a machine-learning-based cybersecurity application designed to identify potentially malicious URLs and detect suspicious credit card transactions.

The application combines phishing URL classification, credit card fraud prediction, transaction-level model explanations, and an interactive security dashboard in one Flask-based platform.

---

## 🚀 Key Features

### 1. Phishing URL Detection
- Analyze submitted URLs for potential phishing activity.
- Machine-learning-based URL classification.
- Display prediction results and confidence scores.
- Identify potentially legitimate and phishing URLs.

### 2. Credit Card Fraud Detection
- Upload transaction datasets in CSV format.
- Analyze large transaction batches.
- Predict potentially fraudulent transactions.
- Display fraud probabilities and risk distributions.
- Apply a configurable model decision threshold.

### 3. Explainable AI
- Display transaction-level model contribution factors.
- Show factors influencing fraud or legitimate predictions.
- Provide an explanation of the model decision threshold.
- Help users understand model outputs rather than relying only on predictions.

### 4. Security Dashboard
- Interactive dashboard for security analysis.
- Phishing and fraud scan statistics.
- Transaction prediction distribution.
- Risk-level distribution.
- Scan history stored using SQLite.

### 5. Reports and Exports
- Download fraud analysis reports in PDF format.
- Export transaction analysis results as CSV.
- Review individual transaction predictions.

---

## 🧰 Technology Stack

| Category | Technologies |
|---|---|
| Programming Language | Python |
| Backend | Flask |
| Frontend | HTML, CSS, JavaScript |
| Machine Learning | Scikit-learn |
| Data Processing | Pandas, NumPy |
| Model Persistence | Joblib |
| Database | SQLite |
| Visualization | Matplotlib |
| PDF Reporting | ReportLab |
| Testing | Pytest |

---

## 🧠 Machine Learning Approach

### Phishing Detection
The phishing detection module uses URL-based machine learning features and text/vectorization techniques to classify URLs.

### Credit Card Fraud Detection
The fraud detection module uses a trained machine-learning classification pipeline with feature scaling and Logistic Regression.

The model estimates fraud probabilities and compares them against a configured decision threshold.

**Important:** A predicted fraud result is a model assessment, not confirmation of actual criminal activity.

---

## 📊 Fraud Model Evaluation

Previously measured validation results:

| Metric | Result |
|---|---:|
| Accuracy | 98% |
| Recall | 92% |
| Precision | 6% |
| ROC-AUC | 0.9721 |
| PR-AUC | 0.719 |

Fraud datasets are highly imbalanced. Accuracy alone is not sufficient to evaluate fraud detection performance.

The relatively low fraud precision means false-positive predictions remain an important limitation. These results should be interpreted in the context of the evaluation dataset and validation procedure.

---

## 🏗️ Project Structure

```text
AI-CyberShield/
│
├── app/
│   ├── __init__.py
│   ├── database.py
│   ├── routes.py
│   ├── templates/
│   │   └── index.html
│   └── static/
│       ├── css/
│       │   └── style.css
│       └── js/
│           └── app.js
│
├── models/
│   ├── phishing/
│   └── fraud/
│
├── datasets/
│   ├── phishing/
│   └── fraud/
│
├── reports/
├── uploads/
├── tests/
│   └── test_app.py
│
├── requirements.txt
├── run.py
├── README.md
└── .gitignore
```

---

## ⚙️ Installation and Setup

### Prerequisites
- Python
- Git
- Visual Studio Code (recommended)

### 1. Clone the repository

```bash
git clone YOUR_GITHUB_REPOSITORY_URL
cd AI-CyberShield
```

### 2. Create a virtual environment

```bash
python -m venv venv
```

### 3. Activate the environment

Windows Git Bash:

```bash
source venv/Scripts/activate
```

Windows PowerShell:

```powershell
venv\Scripts\Activate.ps1
```

### 4. Install dependencies

```bash
pip install -r requirements.txt
```

### 5. Prepare model and dataset files

Place the required trained model files in their respective `models/` directories and datasets in the corresponding `datasets/` directories.

The application requires compatible trained model bundles to run its detection modules.

### 6. Run the application

```bash
python run.py
```

Open your browser:

```text
http://127.0.0.1:5000
```

---

## 🔌 API Endpoints

| Endpoint | Method | Purpose |
|---|---|---|
| `/` | GET | Dashboard |
| `/api/health` | GET | Application health |
| `/api/scan` | POST | URL scanning |
| `/api/fraud/upload` | POST | CSV fraud analysis |
| `/api/history` | GET | Scan history |
| `/api/statistics` | GET | Dashboard statistics |
| `/api/history/clear` | POST | Clear scan history |
| `/api/fraud/report` | POST | Generate PDF report |
| `/api/fraud/explainability` | GET | Fraud model explainability |

---

## 🧪 Testing

Run automated tests:

```bash
pytest -q
```

The current test suite contains six tests, all passing in the latest recorded run.

---

## ⚠️ Limitations and Responsible Use

- Predictions are probabilistic and should not be treated as definitive proof of fraud or phishing.
- Fraud detection performance is affected by severe class imbalance.
- False positives and false negatives are possible.
- Model performance depends on training data quality and representativeness.
- The application is an educational and portfolio project, not a certified production banking or enterprise security system.
- Sensitive financial data should not be uploaded to an untrusted deployment.

---

## 🔮 Future Improvements

- Expanded model evaluation and threshold optimization.
- Improved phishing detection against previously unseen URLs.
- Additional explainability visualizations.
- Authentication and role-based access.
- Secure cloud deployment.
- More comprehensive automated testing.
- Real-time threat intelligence integration.

---

## 👩‍💻 Author

**Deeksha HV**

BCA Student | Artificial Intelligence & Machine Learning

Interests: Python Development, Machine Learning, Data Analytics and Cybersecurity.

---

## 📌 Project Purpose

AI CyberShield was developed as a practical machine-learning and full-stack development project to explore how artificial intelligence can support phishing detection and financial fraud analysis.

**Built with Python, Machine Learning and Flask.**