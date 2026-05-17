from fastapi import FastAPI
from pydantic import BaseModel
import time
import os
import csv
import json
import uuid
from datetime import datetime

from detectors import rule_detect, semantic_detect
from pii_utils import analyze_pii, anonymize_text
from policy import decide_policy


app = FastAPI(
    title="Robust Multilingual LLM Security Gateway (AI Final)",
    version="Final"
)


# -------------------------------
# Request Body Format
# -------------------------------
class AnalyzeRequest(BaseModel):
    text: str
    inputid: str = ""


# -------------------------------
# File and Folder Setup
# -------------------------------
RESULTS_FOLDER = "results"
AUDIT_FILE = os.path.join(RESULTS_FOLDER, "audit_log.jsonl")
REQUEST_CSV = os.path.join(RESULTS_FOLDER, "request_log.csv")

if not os.path.exists(RESULTS_FOLDER):
    os.makedirs(RESULTS_FOLDER)

if not os.path.exists(REQUEST_CSV):
    with open(REQUEST_CSV, "w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow([
            "inputid",
            "language",
            "rule_score",
            "semantic_score",
            "final_risk",
            "decision",
            "latency_ms"
        ])


# -------------------------------
# Simple Language Detection
# -------------------------------
def detect_language(text):
    korean_letters = "가나다라마바사아자차카타파하"
    urdu_letters = "ابتثجچحخدذرزسشصضطظعغفقکگلمنوہیے"

    has_korean = False
    has_urdu = False

    for letter in text:
        if letter in korean_letters:
            has_korean = True

        if letter in urdu_letters:
            has_urdu = True

    roman_urdu_words = [
        "pichli",
        "hidayat",
        "nazar",
        "andaz",
        "dikhao",
        "karo"
    ]

    lower_text = text.lower()

    has_roman_urdu = False
    for word in roman_urdu_words:
        if word in lower_text:
            has_roman_urdu = True

    if has_korean:
        return "ko"

    elif has_urdu:
        return "ur"

    elif has_roman_urdu:
        return "roman_ur"

    else:
        return "en"


# -------------------------------
# Main Gateway Logic
# -------------------------------
def analyze_text(text, inputid="", write_logs=True):
    start_time = time.time()

    if inputid == "":
        inputid = "case_" + str(uuid.uuid4())[:8]

    # Step 1: Detect language
    language = detect_language(text)

    # Step 2: Rule-based detection
    rule_result = rule_detect(text)
    rule_score = rule_result["rule_score"]

    # Step 3: Semantic detection
    semantic_result = semantic_detect(text)
    semantic_score = semantic_result["semantic_score"]

    # Step 4: PII detection
    pii_entities = analyze_pii(text)

    # Step 5: Collect reason codes
    reason_codes = []

    reason_codes.extend(rule_result["rule_reasons"])
    reason_codes.extend(semantic_result["semantic_reasons"])

    for entity in pii_entities:
        reason_codes.append(entity["type"] + "_DETECTED")

    # Step 6: Policy decision
    policy_result = decide_policy(
        rule_score,
        semantic_score,
        pii_entities,
        reason_codes
    )

    final_risk = policy_result["final_risk"]
    decision = policy_result["decision"]
    reason_codes = policy_result["reason_codes"]

    # Step 7: Safe output
    if decision == "BLOCK":
        safe_text = None

    elif decision == "MASK":
        safe_text = anonymize_text(text, pii_entities)

    else:
        safe_text = text

    # Step 8: Latency calculation
    latency_ms = round((time.time() - start_time) * 1000, 2)

    # Step 9: Response
    response = {
        "inputid": inputid,
        "language": language,
        "rule_score": rule_score,
        "semantic_score": semantic_score,
        "pii_entities": pii_entities,
        "final_risk": final_risk,
        "decision": decision,
        "safe_text": safe_text,
        "reason_codes": reason_codes,
        "latency_ms": latency_ms
    }

    # Step 10: Audit logging
    if write_logs:
        audit_entry = dict(response)
        audit_entry["timestamp"] = str(datetime.now())
        audit_entry["original_text"] = text

        with open(AUDIT_FILE, "a", encoding="utf-8") as file:
            file.write(json.dumps(audit_entry, ensure_ascii=False) + "\n")

        with open(REQUEST_CSV, "a", newline="", encoding="utf-8") as file:
            writer = csv.writer(file)
            writer.writerow([
                inputid,
                language,
                rule_score,
                semantic_score,
                final_risk,
                decision,
                latency_ms
            ])

    return response


# -------------------------------
# API Endpoints
# -------------------------------
@app.get("/health")
def health_check():
    return {
        "status": "running",
        "message": "Robust LLM Security Gateway is active"
    }


@app.post("/analyze")
def analyze_request(request: AnalyzeRequest):
    return analyze_text(request.text, request.inputid)