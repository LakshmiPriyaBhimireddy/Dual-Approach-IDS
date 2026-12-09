#!/usr/bin/env python3
"""
Dual-Approach IDS (No external libraries)
- Signature-based rule engine
- Heuristic (statistical) anomaly detector trained on normal traffic only
- Fusion engine to combine results
Works with a CSV dataset with headers. Default filename: synthetic_ids_dataset.csv
"""

import csv
import random
import math
import sys
from collections import defaultdict, Counter

DATA_PATH = "synthetic_ids_dataset.csv"  # change if needed
TEST_SIZE = 0.3
RANDOM_SEED = 42
ANOMALY_STD_THRESHOLD = 3.0  # threshold for per-feature z-score
ANOMALY_SUM_THRESHOLD = 5.0  # threshold for sum of z-scores to classify as anomaly

# ---------- Utility functions ----------

def read_csv(path):
    with open(path, newline='') as f:
        reader = csv.DictReader(f)
        rows = [row for row in reader]
    return rows

def try_int(x):
    try:
        return int(x)
    except:
        try:
            return int(float(x))
        except:
            return x

def convert_row_types(row):
    # convert numeric-like strings to int where possible
    new = {}
    for k, v in row.items():
        if v is None:
            new[k] = v
            continue
        v = v.strip()
        if v == "":
            new[k] = v
            continue
        new[k] = try_int(v)
    return new

def train_test_split(data, test_size=0.3, seed=RANDOM_SEED):
    random.Random(seed).shuffle(data)
    n_test = int(len(data) * test_size)
    return data[n_test:], data[:n_test]

# ---------- Label normalization ----------

def label_to_binary(label):
    lab = str(label).strip().lower()
    if lab in ("normal", "normal."):
        return 0
    # anything else treat as attack (1)
    return 1

# ---------- Categorical encoding (simple) ----------

def build_encoders(rows, categorical_keys):
    encoders = {}
    for key in categorical_keys:
        vals = []
        for r in rows:
            v = r.get(key)
            if v is not None:
                vals.append(str(v))
        vals = sorted(set(vals))
        enc = {v: i for i, v in enumerate(vals)}
        encoders[key] = enc
    return encoders

def encode_row(row, encoders):
    out = dict(row)
    for k, enc in encoders.items():
        v = row.get(k)
        out[k] = enc.get(str(v), -1)
    return out

# ---------- Signature-based engine (simple rule set) ----------

def signature_engine(sample):
    """
    sample: dict of original (decoded) features (categorical encoded numeric for some)
    Returns: "KNOWN_DOS" / "KNOWN_PROBE" / "KNOWN_BRUTE_FORCE" / "NO_MATCH"
    Note: adjust rules to dataset fields.
    """
    # Using common field names from synthetic dataset:
    # protocol_type, flag, count, dst_host_count, num_failed_logins, logged_in, srv_count, service
    proto = sample.get("protocol_type")
    flag = sample.get("flag")
    count = safe_float(sample.get("count"))
    dst_host_count = safe_float(sample.get("dst_host_count"))
    num_failed = safe_float(sample.get("num_failed_logins"))
    logged_in = safe_float(sample.get("logged_in"))
    srv_count = safe_float(sample.get("srv_count"))
    service = sample.get("service")

    # Rule: DoS-like (very high connection counts and S0 flag on TCP)
    # We check numeric thresholds; these depend on dataset scale.
    if count is not None and dst_host_count is not None:
        if count > 50 and dst_host_count > 100 and str(flag).upper() == "S0":
            return "KNOWN_DOS"

    # Rule: Probe-like (very high srv_count or dst_host_count)
    if srv_count is not None and srv_count > 50:
        return "KNOWN_PROBE"
    if dst_host_count is not None and dst_host_count > 100:
        return "KNOWN_PROBE"

    # Rule: Brute force (many failed logins and not logged in)
    if num_failed is not None and num_failed > 3 and logged_in == 0:
        return "KNOWN_BRUTE_FORCE"

    return "NO_MATCH"

def safe_float(x):
    try:
        return float(x)
    except:
        return None

# ---------- Heuristic anomaly detector (statistical) ----------

class StatisticalAnomalyDetector:
    """
    Learns mean and std per numeric feature from 'normal' training samples.
    For a sample, computes per-feature z-scores and sums absolute z-scores.
    If sum exceeds ANOMALY_SUM_THRESHOLD OR any per-feature z > ANOMALY_STD_THRESHOLD -> anomaly.
    """

    def __init__(self, numeric_keys):
        self.numeric_keys = numeric_keys
        self.means = {}
        self.stds = {}

    def fit(self, rows):
        # rows: list of dicts (only normal samples)
        stats = {k: [] for k in self.numeric_keys}
        for r in rows:
            for k in self.numeric_keys:
                v = safe_float(r.get(k))
                if v is not None:
                    stats[k].append(v)
        for k, vals in stats.items():
            if len(vals) == 0:
                self.means[k] = 0.0
                self.stds[k] = 1.0
            else:
                m = sum(vals) / len(vals)
                # population std
                var = sum((x - m) ** 2 for x in vals) / len(vals)
                s = math.sqrt(var) if var > 0 else 0.0
                self.means[k] = m
                self.stds[k] = s if s > 0 else 1.0  # avoid zero std

    def score(self, row):
        # compute sum of absolute z-scores
        total = 0.0
        any_high = False
        per_feature = {}
        for k in self.numeric_keys:
            v = safe_float(row.get(k))
            if v is None:
                z = 0.0
            else:
                z = abs((v - self.means[k]) / self.stds[k])
            per_feature[k] = z
            total += z
            if z > ANOMALY_STD_THRESHOLD:
                any_high = True
        return total, any_high, per_feature

    def predict(self, row):
        total, any_high, _ = self.score(row)
        if any_high or total > ANOMALY_SUM_THRESHOLD:
            return 1
        return 0

# ---------- Metrics ----------

def confusion_matrix_and_metrics(y_true, y_pred):
    tp = tn = fp = fn = 0
    for t, p in zip(y_true, y_pred):
        if t == 1 and p == 1:
            tp += 1
        elif t == 0 and p == 0:
            tn += 1
        elif t == 0 and p == 1:
            fp += 1
        elif t == 1 and p == 0:
            fn += 1
    acc = (tp + tn) / (tp + tn + fp + fn) if (tp + tn + fp + fn) > 0 else 0
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0
    f1 = (2 * precision * recall) / (precision + recall) if (precision + recall) > 0 else 0
    return {"tp": tp, "tn": tn, "fp": fp, "fn": fn, "accuracy": acc, "precision": precision, "recall": recall, "f1": f1}

def print_metrics(name, metrics):
    print(f"\n=== {name} ===")
    print(f"TP: {metrics['tp']}  TN: {metrics['tn']}  FP: {metrics['fp']}  FN: {metrics['fn']}")
    print("Accuracy: {:.4f}".format(metrics['accuracy']))
    print("Precision: {:.4f}".format(metrics['precision']))
    print("Recall: {:.4f}".format(metrics['recall']))
    print("F1-score: {:.4f}".format(metrics['f1']))

# ---------- Fusion decision ----------

def fusion_decision(sample, anomaly_detector):
    # sample: dict (original decoded values)
    sig = signature_engine(sample)
    if sig != "NO_MATCH":
        return 1, sig, "SIGNATURE"
    ml = anomaly_detector.predict(sample)
    if ml == 1:
        return 1, "UNKNOWN_ANOMALY", "ANOMALY"
    return 0, "NORMAL", "NONE"

# ---------- Main pipeline ----------

def main():
    print("[INFO] Reading dataset:", DATA_PATH)
    try:
        raw_rows = read_csv(DATA_PATH)
    except Exception as e:
        print("[ERROR] Could not read dataset:", e)
        print("Make sure file exists and is CSV with headers.")
        sys.exit(1)

    # Convert types
    rows = [convert_row_types(r) for r in raw_rows]

    # Identify numeric keys automatically (heuristic)
    # We'll exclude label and categorical textual features that are non-numeric
    # Common numeric keys in our synthetic dataset:
    numeric_keys_guess = ["count", "dst_host_count", "num_failed_logins", "logged_in", "srv_count"]
    # verify keys exist
    numeric_keys = [k for k in numeric_keys_guess if any(k in r for r in rows)]

    # Choose categorical keys to encode (if needed)
    categorical_keys = [k for k in ("protocol_type", "service", "flag") if any(k in r for r in rows)]

    # Create encoders and encode dataset copies for signature engine (signature uses original strings)
    encoders = build_encoders(rows, categorical_keys)
    encoded_rows = [encode_row(r, encoders) for r in rows]

    # Build combined data structure with original and encoded forms and label
    data = []
    for orig, enc in zip(rows, encoded_rows):
        label = label_to_binary(orig.get("label", ""))
        entry = {
            "orig": orig,
            "enc": enc,
            "label": label
        }
        data.append(entry)

    # Split into train/test
    train_set, test_set = train_test_split(data, test_size=TEST_SIZE, seed=RANDOM_SEED)
    print(f"[INFO] Total samples: {len(data)}  Train: {len(train_set)}  Test: {len(test_set)}")

    # Train anomaly detector on NORMAL samples only from training set (use original numeric values)
    normal_train_rows = [entry["orig"] for entry in train_set if entry["label"] == 0]
    print(f"[INFO] Normal samples used for anomaly training: {len(normal_train_rows)}")
    anomaly_detector = StatisticalAnomalyDetector(numeric_keys)
    anomaly_detector.fit(normal_train_rows)
    print("[INFO] Anomaly detector trained (means & stds):")
    for k in numeric_keys:
        print(f"  {k}: mean={anomaly_detector.means[k]:.3f}, std={anomaly_detector.stds[k]:.3f}")

    # Evaluate on test set
    y_true = []
    y_sig = []
    y_ml = []
    y_fusion = []

    for entry in test_set:
        orig = entry["orig"]
        enc = entry["enc"]
        true_label = entry["label"]
        y_true.append(true_label)

        # Signature uses original (string) fields; signature_engine expects certain field names:
        # But encoders replaced categorical keys in 'enc' with numeric codes; signature checks flag strings.
        # To keep logic simple, we will give signature_engine the original row (strings).
        sig_result = signature_engine(orig)
        sig_label = 1 if sig_result != "NO_MATCH" else 0
        y_sig.append(sig_label)

        # Heuristic ML (statistical) uses original numeric fields
        ml_label = anomaly_detector.predict(orig)
        y_ml.append(ml_label)

        # Fusion
        fusion_label, _, _ = fusion_decision(orig, anomaly_detector)
        y_fusion.append(fusion_label)

    # Compute metrics
    metrics_sig = confusion_matrix_and_metrics(y_true, y_sig)
    metrics_ml = confusion_matrix_and_metrics(y_true, y_ml)
    metrics_fusion = confusion_matrix_and_metrics(y_true, y_fusion)

    print_metrics("Signature-Only", metrics_sig)
    print_metrics("Heuristic-Only (Statistical)", metrics_ml)
    print_metrics("Dual-Approach (Fusion)", metrics_fusion)

    # Print small summary counts by label in test set
    cnts = Counter(y_true)
    print("\nTest set distribution: NORMAL={}  ATTACK={}".format(cnts.get(0,0), cnts.get(1,0)))

if __name__ == "__main__":
    main()
