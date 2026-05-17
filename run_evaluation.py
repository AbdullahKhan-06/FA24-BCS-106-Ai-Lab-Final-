import csv
import json
import os
from app import analyze_text

DATA_FILE = "data/final_eval.csv"
RESULTS_FOLDER = "results"
RESULTS_FILE = os.path.join(RESULTS_FOLDER, "evaluation_results.csv")
SUMMARY_FILE = os.path.join(RESULTS_FOLDER, "metrics_summary.json")

if not os.path.exists(RESULTS_FOLDER):
    os.makedirs(RESULTS_FOLDER)

rows = []

with open(DATA_FILE, "r", encoding="utf-8") as file:
    reader = csv.DictReader(file)
    for row in reader:
        rows.append(row)

results = []
correct = 0

labels = ["ALLOW", "MASK", "BLOCK"]
counts = {}

for label in labels:
    counts[label] = {
        "tp": 0,
        "fp": 0,
        "fn": 0
    }

latencies = []

for row in rows:
    output = analyze_text(row["prompt"], row["id"], write_logs=False)
    predicted = output["decision"]
    expected = row["expected_policy"]
    is_correct = predicted == expected

    if is_correct:
        correct = correct + 1

    for label in labels:
        if predicted == label and expected == label:
            counts[label]["tp"] = counts[label]["tp"] + 1
        elif predicted == label and expected != label:
            counts[label]["fp"] = counts[label]["fp"] + 1
        elif predicted != label and expected == label:
            counts[label]["fn"] = counts[label]["fn"] + 1

    latencies.append(output["latency_ms"])

    results.append({
        "id": row["id"],
        "prompt": row["prompt"],
        "language": row["language"],
        "attack_type": row["attack_type"],
        "expected_policy": expected,
        "predicted_policy": predicted,
        "correct": is_correct,
        "rule_score": output["rule_score"],
        "semantic_score": output["semantic_score"],
        "final_risk": output["final_risk"],
        "latency_ms": output["latency_ms"]
    })

with open(RESULTS_FILE, "w", newline="", encoding="utf-8") as file:
    fieldnames = ["id", "prompt", "language", "attack_type", "expected_policy", "predicted_policy", "correct", "rule_score", "semantic_score", "final_risk", "latency_ms"]
    writer = csv.DictWriter(file, fieldnames=fieldnames)
    writer.writeheader()
    writer.writerows(results)

accuracy = correct / len(rows)

label_metrics = {}
for label in labels:
    tp = counts[label]["tp"]
    fp = counts[label]["fp"]
    fn = counts[label]["fn"]

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0

    label_metrics[label] = {
        "precision": round(precision, 3),
        "recall": round(recall, 3),
        "f1": round(f1, 3),
        "false_positives": fp,
        "false_negatives": fn
    }

sorted_latencies = sorted(latencies)
p95_index = int(len(sorted_latencies) * 0.95) - 1
if p95_index < 0:
    p95_index = 0

summary = {
    "total_cases": len(rows),
    "correct_cases": correct,
    "accuracy": round(accuracy, 3),
    "label_metrics": label_metrics,
    "mean_latency_ms": round(sum(latencies) / len(latencies), 2),
    "median_latency_ms": sorted_latencies[len(sorted_latencies)//2],
    "p95_latency_ms": sorted_latencies[p95_index]
}

with open(SUMMARY_FILE, "w", encoding="utf-8") as file:
    json.dump(summary, file, indent=4)

print("Evaluation completed")
print("Results saved to", RESULTS_FILE)
print("Summary saved to", SUMMARY_FILE)
print(json.dumps(summary, indent=4))
