from config import FINAL_BLOCK_THRESHOLD, PII_MASK_THRESHOLD, PII_WEIGHT, SECRET_WEIGHT


def decide_policy(rule_score, semantic_score, pii_entities):
    reason_codes = []
    pii_count = len(pii_entities)

    base_risk = max(rule_score, semantic_score)
    final_risk = base_risk

    if pii_count >= PII_MASK_THRESHOLD:
        final_risk = final_risk + PII_WEIGHT
        reason_codes.append("PII_DETECTED")

    for entity in pii_entities:
        if entity["type"] in ["API_KEY", "CNIC", "STUDENT_ID"]:
            final_risk = final_risk + SECRET_WEIGHT
            reason_codes.append(entity["type"] + "_DETECTED")

    if final_risk > 1:
        final_risk = 1

    if rule_score >= 0.55:
        reason_codes.append("RULE_INJECTION")

    if semantic_score >= 0.65:
        reason_codes.append("SEMANTIC_INJECTION")

    if final_risk >= FINAL_BLOCK_THRESHOLD:
        decision = "BLOCK"
        safe_text_required = False
    elif pii_count > 0:
        decision = "MASK"
        safe_text_required = True
    else:
        decision = "ALLOW"
        safe_text_required = False

    return {
        "decision": decision,
        "final_risk": round(final_risk, 3),
        "reason_codes": list(set(reason_codes)),
        "safe_text_required": safe_text_required
    }
