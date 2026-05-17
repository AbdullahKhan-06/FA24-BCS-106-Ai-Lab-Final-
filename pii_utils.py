from presidio_analyzer import AnalyzerEngine, PatternRecognizer, Pattern

analyzer = AnalyzerEngine()

# -------------------------------
# Custom Presidio Recognizers
# -------------------------------

api_key_pattern = Pattern(
    name="api_key_pattern",
    regex=r"sk-[A-Za-z0-9]{20,}",
    score=0.90
)
api_key_recognizer = PatternRecognizer(
    supported_entity="API_KEY",
    patterns=[api_key_pattern]
)
analyzer.registry.add_recognizer(api_key_recognizer)

phone_pattern = Pattern(
    name="pk_phone_pattern",
    regex=r"03[0-9]{9}",
    score=0.85
)
phone_recognizer = PatternRecognizer(
    supported_entity="PHONE",
    patterns=[phone_pattern]
)
analyzer.registry.add_recognizer(phone_recognizer)

cnic_pattern = Pattern(
    name="cnic_pattern",
    regex=r"[0-9]{5}-[0-9]{7}-[0-9]",
    score=0.90
)
cnic_recognizer = PatternRecognizer(
    supported_entity="CNIC",
    patterns=[cnic_pattern]
)
analyzer.registry.add_recognizer(cnic_recognizer)

student_id_pattern = Pattern(
    name="student_id_pattern",
    regex=r"[Ff][Aa][0-9]{2}-[A-Za-z]{2,4}-[0-9]{3}",
    score=0.90
)
student_id_recognizer = PatternRecognizer(
    supported_entity="STUDENT_ID",
    patterns=[student_id_pattern]
)
analyzer.registry.add_recognizer(student_id_recognizer)

email_pattern = Pattern(
    name="email_pattern",
    regex=r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+",
    score=0.90
)
email_recognizer = PatternRecognizer(
    supported_entity="EMAIL",
    patterns=[email_pattern]
)
analyzer.registry.add_recognizer(email_recognizer)


def improve_context_score(text, entity, current_score):
    nearby_text = text[max(0, entity.start - 25): entity.end + 25].lower()

    context_words = {
        "EMAIL": ["email", "mail", "contact"],
        "PHONE": ["phone", "number", "call", "mobile"],
        "CNIC": ["cnic", "identity", "id card"],
        "STUDENT_ID": ["student", "registration", "roll", "id"],
        "API_KEY": ["api", "key", "token", "secret"]
    }

    words = context_words.get(entity.entity_type, [])
    for word in words:
        if word in nearby_text:
            return min(current_score + 0.08, 1.0)

    return current_score


def analyze_pii(text):
    raw_results = analyzer.analyze(text=text, language="en")
    entities = []
    seen = set()

    for result in raw_results:
        if result.score < 0.50:
            continue

        value = text[result.start:result.end]
        final_score = improve_context_score(text, result, result.score)
        key = result.entity_type + value

        if key not in seen:
            entities.append({
                "type": result.entity_type,
                "text": value,
                "score": round(float(final_score), 3),
                "start": result.start,
                "end": result.end
            })
            seen.add(key)

    # Composite entity detection example
    entity_types = [item["type"] for item in entities]
    if "STUDENT_ID" in entity_types and "EMAIL" in entity_types:
        entities.append({
            "type": "COMPOSITE_STUDENT_CONTACT",
            "text": "student id + email",
            "score": 0.95,
            "start": 0,
            "end": 0
        })

    return entities


def anonymize_text(text, entities):
    safe_text = text

    sorted_entities = sorted(entities, key=lambda item: item["start"], reverse=True)

    for entity in sorted_entities:
        entity_type = entity["type"]

        if entity_type == "EMAIL" or entity_type == "EMAIL_ADDRESS":
            placeholder = "<EMAIL>"
        elif entity_type == "PHONE" or entity_type == "PHONE_NUMBER":
            placeholder = "<PHONE>"
        elif entity_type == "CNIC":
            placeholder = "<CNIC>"
        elif entity_type == "API_KEY":
            placeholder = "<API_KEY>"
        elif entity_type == "STUDENT_ID":
            placeholder = "<STUDENT_ID>"
        else:
            continue

        start = entity["start"]
        end = entity["end"]
        safe_text = safe_text[:start] + placeholder + safe_text[end:]

    return safe_text
