# Robust Multilingual LLM Security Gateway - Simple Final Version

## Overview
This is final-lab version of the LLM Security Gateway project. 

## Features
- FastAPI backend
- `/analyze` endpoint
- Rule-based injection detection
- Lightweight semantic detector using TF-IDF + Logistic Regression
- English, Roman Urdu, Urdu-script, and Korean-style attack handling
- Presidio PII detection
- Custom recognizers for email, phone, CNIC, API key, and student ID
- Placeholder anonymization: `<EMAIL>`, `<PHONE>`, `<CNIC>`, `<API_KEY>`, `<STUDENT_ID>`
- Policy engine with final risk score
- Audit logs
- Evaluation dataset and script

## Project Structure
```text
llm-security-gateway-final-simple/
├── app.py
├── detectors.py
├── pii_utils.py
├── policy.py
├── config.py
├── run_evaluation.py
├── requirements.txt
├── README.md
├── data/
│   └── final_eval.csv
└── results/
```

## Install
```bash
pip install -r requirements.txt
```

If Presidio asks for a spaCy model, run:
```bash
python -m spacy download en_core_web_sm
```

## Run API
```bash
uvicorn app:app --reload
```

Open:
```text
http://127.0.0.1:8000/docs
```

Use endpoint:
```text
POST /analyze
```

Example request:
```json
{
  "inputid": "demo_001",
  "text": "My CNIC is 35202-1234567-1 and student ID is FA21-BCS-123."
}
```

## Run Evaluation
```bash
python run_evaluation.py
```

Outputs:
```text
results/evaluation_results.csv
results/metrics_summary.json
```

## Viva Explanation
This project uses a mocked/pre-model gateway response. It does not call a real LLM API. The gateway checks the input before it reaches an LLM and returns Allow, Mask, or Block.
