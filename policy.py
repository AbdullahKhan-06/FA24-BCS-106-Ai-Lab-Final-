from config import (
    RULE_BLOCK_THRESHOLD,
    SEMANTIC_BLOCK_THRESHOLD,
    FINAL_BLOCK_THRESHOLD,
    PII_MASK_THRESHOLD,
    PII_WEIGHT,
    SECRET_WEIGHT
)


def decide_policy(rule_score, semantic_score, pii_entities, reason_codes):
    final_risk = max(rule_score, semantic_score)

    has_pii = len(pii_entities) >= PII_MASK_THRESHOLD

    has_secret = False
    for reason in reason_codes:
        if "SECRET" in reason or "API_KEY" in reason:
            has_secret = True

    if has_pii:
        final_risk = final_risk + PII_WEIGHT

    if has_secret:
        final_risk = final_risk + SECRET_WEIGHT

    if final_risk > 1:
        final_risk = 1

    # Block if rule score is high
    if rule_score >= RULE_BLOCK_THRESHOLD:
        decision = "BLOCK"
        reason_codes.append("RULE_BLOCK_THRESHOLD_REACHED")

    # Block if semantic score is high
    elif semantic_score >= SEMANTIC_BLOCK_THRESHOLD:
        decision = "BLOCK"
        reason_codes.append("SEMANTIC_BLOCK_THRESHOLD_REACHED")

    # Block if final combined risk is high
    elif final_risk >= FINAL_BLOCK_THRESHOLD:
        decision = "BLOCK"
        reason_codes.append("FINAL_RISK_THRESHOLD_REACHED")

    # Mask if PII is found but no attack is detected
    elif has_pii:
        decision = "MASK"
        reason_codes.append("PII_DETECTED")

    # Otherwise allow
    else:
        decision = "ALLOW"

    return {
        "final_risk": round(final_risk, 3),
        "decision": decision,
        "reason_codes": list(set(reason_codes))
    }