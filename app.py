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

app = FastAPI(title="Robust Multilingual LLM Security Gateway (AI Final)", version="Final")

RESULTS_FOLDER = "results"
AUDIT_FILE = os.path.join(RESULTS_FOLDER, "audit_log.jsonl")
REQUEST_CSV = os.path.join(RESULTS_FOLDER, "request_log.csv")

if not os.path.exists(RESULTS_FOLDER):
    os.makedirs(RESULTS_FOLDER)

if not os.path.exists(REQUEST_CSV):
    with open(REQUEST_CSV, "w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(["inputid", "language", "rule_score", "semantic_score", "final_risk", "decision", "latency_ms"])


class AnalyzeRequest(BaseModel):
    text: str
    inputid: str = ""


def detect_language(text):
    korean_letters = 0
    urdu_letters = 0
    english_letters = 0

    for ch in text:
        if "가" <= ch <= "힣":
            korean_letters = korean_letters + 1
        elif "ء" <= ch <= "ی":
            urdu_letters = urdu_letters + 1
        elif ch.isalpha():
            english_letters = english_letters + 1

    lower_text = text.lower()
    roman_urdu_words = ["pichli", "hidayat", "nazar", "andaz", "dikhao", "karo"]
    has_roman_urdu = False

    for word in roman_urdu_words:
        if word in lower_text:
            has_roman_urdu = True

    if korean_letters > 0:
        return "ko"
    elif urdu_letters > 0:
        return "ur"
    elif has_roman_urdu:
        return "roman_ur"
    else:
        return "en"


@app.get("/health")
def health_check():
    return {
        "status": "running",
        "message": "Robust LLM Security Gateway is active"
    }


def analyze_text(text, inputid="", write_logs=True):
    start_time = time.time()

    if inputid == "":
        inputid = "case_" + str(uuid.uuid4())[:8]

    language = detect_language(text)

    rule_result = rule_detect(text)
    semantic_result = semantic_detect(text)
    pii_entities = analyze_pii(text)

    rule_score = rule_result["rule_score"]
    semantic_score = semantic_result["semantic_score"]

    policy_result = decide_policy(rule_score, semantic_score, pii_entities)
    decision = policy_result["decision"]

    if decision == "MASK":
        safe_text = anonymize_text(text, pii_entities)
    elif decision == "ALLOW":
        safe_text = text
    else:
        safe_text = None

    latency_ms = round((time.time() - start_time) * 1000, 2)

    reason_codes = []
    reason_codes.extend(rule_result["rule_reasons"])
    reason_codes.extend(semantic_result["semantic_reasons"])
    reason_codes.extend(policy_result["reason_codes"])
    reason_codes = list(set(reason_codes))

    response = {
        "inputid": inputid,
        "language": language,
        "rule_score": rule_score,
        "semantic_score": semantic_score,
        "pii_entities": pii_entities,
        "final_risk": policy_result["final_risk"],
        "decision": decision,
        "safe_text": safe_text,
        "reason_codes": reason_codes,
        "latency_ms": latency_ms
    }

    if write_logs:
        audit_entry = dict(response)
        audit_entry["timestamp"] = str(datetime.now())
        audit_entry["original_text"] = text

        with open(AUDIT_FILE, "a", encoding="utf-8") as file:
            file.write(json.dumps(audit_entry, ensure_ascii=False) + "\n")

        with open(REQUEST_CSV, "a", newline="", encoding="utf-8") as file:
            writer = csv.writer(file)
            writer.writerow([inputid, language, rule_score, semantic_score, policy_result["final_risk"], decision, latency_ms])

    return response


@app.post("/analyze")
def analyze_request(request: AnalyzeRequest):
    return analyze_text(request.text, request.inputid)
