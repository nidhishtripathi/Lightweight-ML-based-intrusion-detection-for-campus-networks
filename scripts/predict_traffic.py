#!/usr/bin/env python3
"""
predict_traffic.py – Real-Time / Batch Intrusion Detection Inference Engine
Project: Lightweight ML-Based Intrusion Detection for Campus Networks

Key Highlights:
1. Model Loading: Loads trained binary and multiclass pipelines (Random Forest, Linear SVM, Logistic Regression).
2. Input Flexibility: Accepts raw network flow CSVs (with Flow IDs, IPs, Timestamps) or pre-processed feature CSVs.
3. Feature Validation:
   - Validates presence of all 63 required flow metrics.
   - Gracefully strips identifier columns to avoid data leakage.
   - Robustly cleans infinite and missing values (e.g. Flow Bytes/s, Flow Packets/s).
4. Prediction Capabilities:
   - Binary Mode: Predicts 'Benign' (0) vs 'Attack' (1) with confidence scores.
   - Multiclass Mode: Categorizes into 5 verified classes: Benign, DDoS, DoS, Spoofing, Brute Force.
   - Combined Mode: Outputs both binary and fine-grained attack classifications in a single pass.
5. High-Throughput Benchmarking:
   - Measures total execution time, latency per flow (µs/flow), and processing throughput (flows/sec).
6. Result Export:
   - Appends predictions and confidence scores to input records and saves to a separate output CSV.
"""

import os
import sys
import time
import json
import argparse
from datetime import datetime
from pathlib import Path
import pandas as pd
import numpy as np
import joblib

# Paths
BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_MODEL_DIR = BASE_DIR / "models" / "full"
DEFAULT_SPLITS_DIR = BASE_DIR / "data" / "splits"
DEFAULT_PREDICTIONS_DIR = BASE_DIR / "predictions"
CONFIG_PATH = DEFAULT_SPLITS_DIR / "split_config.json"
MANIFEST_PATH = BASE_DIR / "data" / "feature_prepared" / "feature_manifest.json"

DEFAULT_PREDICTIONS_DIR.mkdir(parents=True, exist_ok=True)

# 5 Verified Classes
VERIFIED_CLASSES = ["Benign", "DDoS", "DoS", "Spoofing", "Brute Force"]
CLASS_TO_INT = {c: i for i, c in enumerate(VERIFIED_CLASSES)}
INT_TO_CLASS = {i: c for i, c in enumerate(VERIFIED_CLASSES)}

def parse_args():
    parser = argparse.ArgumentParser(
        description="Predict network intrusions on flow records using trained lightweight ML pipelines."
    )
    parser.add_argument(
        "--input", "-i", type=str, required=True,
        help="Path to input network flow CSV or CSV.GZ file to classify."
    )
    parser.add_argument(
        "--output", "-o", type=str, default=None,
        help="Path to save enriched predictions CSV (defaults to predictions/predicted_<timestamp>.csv)."
    )
    parser.add_argument(
        "--model", "-m", type=str, default="random_forest",
        choices=["random_forest", "linear_svm", "logistic_regression"],
        help="Trained model architecture to use for scoring (default: random_forest)."
    )
    parser.add_argument(
        "--task", "-t", type=str, default="both",
        choices=["binary", "multiclass", "both"],
        help="Prediction task: 'binary' (Benign vs Attack), 'multiclass' (5 classes), or 'both' (default: both)."
    )
    parser.add_argument(
        "--model-dir", type=str, default=str(DEFAULT_MODEL_DIR),
        help="Directory containing saved .joblib models (default: models/full)."
    )
    parser.add_argument(
        "--nrows", "-n", type=int, default=None,
        help="Maximum number of rows to load and predict (useful for rapid testing)."
    )
    return parser.parse_args()

def load_feature_manifest() -> list:
    """Load the canonical 63 lightweight feature column names."""
    if CONFIG_PATH.exists():
        with open(CONFIG_PATH, "r", encoding="utf-8") as f:
            cfg = json.load(f)
            return cfg.get("feature_list", [])
    elif MANIFEST_PATH.exists():
        with open(MANIFEST_PATH, "r", encoding="utf-8") as f:
            cfg = json.load(f)
            return cfg.get("candidate_features_lightweight", [])
    else:
        raise FileNotFoundError("Could not find feature configuration or manifest to validate columns.")

def validate_and_prepare_features(df: pd.DataFrame, expected_features: list) -> pd.DataFrame:
    """
    Validates column presence, handles missing/case variations,
    converts to numeric float32, and imputes NaNs/infinities.
    """
    col_map = {str(c).strip().lower(): c for c in df.columns}
    missing_cols = []
    found_cols = {}

    for exp_feat in expected_features:
        exp_clean = exp_feat.strip().lower()
        if exp_clean in col_map:
            found_cols[exp_feat] = col_map[exp_clean]
        else:
            missing_cols.append(exp_feat)

    if missing_cols:
        # If less than 10% missing, impute with 0.0 with warning; otherwise raise error
        if len(missing_cols) > len(expected_features) * 0.15:
            raise ValueError(
                f"Input file is missing {len(missing_cols)} required features: {missing_cols[:5]}... "
                f"Ensure the input contains CICFlowMeter flow statistics."
            )
        print(f"[Warning] Imputing {len(missing_cols)} missing columns with 0.0: {missing_cols[:3]}...")

    X = pd.DataFrame(index=df.index)
    for exp_feat in expected_features:
        if exp_feat in found_cols:
            orig_col = found_cols[exp_feat]
            # Coerce to numeric
            s = pd.to_numeric(df[orig_col], errors="coerce")
            # Replace infs with nan
            s = s.replace([np.inf, -np.inf], np.nan)
            # Impute median or 0
            if s.isna().any():
                fill_val = float(s.median()) if not np.isnan(s.median()) else 0.0
                s = s.fillna(fill_val)
            X[exp_feat] = s.astype(np.float32)
        else:
            X[exp_feat] = np.float32(0.0)

    return X

def load_pipeline(model_dir: Path, model_name: str, task: str):
    """Loads the specified joblib model pipeline."""
    if task == "binary":
        filename = f"{model_name}.joblib"
    else:
        filename = f"{model_name}_multiclass.joblib"

    model_path = model_dir / filename
    if not model_path.exists():
        # Fallback check in models/multiclass/ or models/binary/
        alt_path = BASE_DIR / "models" / ("multiclass" if task == "multiclass" else "binary") / f"{model_name}.joblib"
        if alt_path.exists():
            model_path = alt_path
        else:
            raise FileNotFoundError(f"Model pipeline not found at {model_path} (or {alt_path}).")

    return joblib.load(model_path), model_path

def main():
    args = parse_args()
    input_path = Path(args.input)
    model_dir = Path(args.model_dir)

    print("=" * 75)
    print("      LIGHTWEIGHT ML INTRUSION DETECTION TRAFFIC PREDICTION ENGINE")
    print("=" * 75)

    if not input_path.exists():
        raise FileNotFoundError(f"Input flow file not found: {input_path}")

    # 1. Load Expected Feature List
    expected_features = load_feature_manifest()
    print(f"[1/5] Loaded feature validator schema: {len(expected_features)} required flow metrics.")

    # 2. Read Input Data
    print(f"[2/5] Reading input flows from: {input_path.name} ...")
    t0_read = time.time()
    input_df = pd.read_csv(input_path, nrows=args.nrows, low_memory=False)
    read_time = time.time() - t0_read
    print(f"      Loaded {len(input_df):,} records ({input_df.shape[1]} columns) in {read_time:.2f}s.")

    # 3. Validate & Clean Feature Matrix
    print("[3/5] Validating and preparing feature matrix (zero data leakage) ...")
    t0_val = time.time()
    X = validate_and_prepare_features(input_df, expected_features)
    prep_time = time.time() - t0_val
    print(f"      Feature matrix prepared: shape={X.shape} in {prep_time:.2f}s.")

    # Copy input for output enrichment
    result_df = input_df.copy()

    # 4. Perform Predictions
    print(f"[4/5] Executing inference with model='{args.model}' (task='{args.task}') ...")
    tasks_to_run = ["binary", "multiclass"] if args.task == "both" else [args.task]

    benchmarks = {}

    for task_name in tasks_to_run:
        pipe, model_file = load_pipeline(model_dir, args.model, task_name)
        print(f"      - Loaded {task_name.upper()} model pipeline: {model_file.name}")

        # Warmup
        _ = pipe.predict(X.iloc[:min(100, len(X))])

        t0_infer = time.time()
        preds = pipe.predict(X)
        elapsed_infer = time.time() - t0_infer

        latency_us = (elapsed_infer / len(X)) * 1_000_000.0
        throughput = len(X) / elapsed_infer if elapsed_infer > 0 else 0.0

        benchmarks[task_name] = {
            "elapsed_ms": elapsed_infer * 1000.0,
            "latency_us": latency_us,
            "throughput": throughput
        }

        # Calculate probabilities or confidence scores
        confidences = None
        clf = pipe.named_steps.get("clf", None)
        if hasattr(clf, "predict_proba"):
            probs = pipe.predict_proba(X)
            confidences = np.max(probs, axis=1)
        elif hasattr(clf, "decision_function"):
            dec_scores = pipe.decision_function(X)
            if task_name == "binary":
                # Sigmoid approximation for margin score
                confidences = 1.0 / (1.0 + np.exp(-np.clip(dec_scores, -15, 15)))
            else:
                confidences = np.max(dec_scores, axis=1)

        if task_name == "binary":
            result_df["pred_binary"] = preds
            result_df["pred_label"] = np.where(preds == 0, "Benign", "Attack")
            if confidences is not None:
                result_df["pred_confidence"] = np.round(confidences, 4)
        else:
            result_df["pred_multiclass_id"] = preds
            result_df["pred_multiclass_label"] = [INT_TO_CLASS.get(p, "Unknown") for p in preds]
            if confidences is not None:
                result_df["pred_multiclass_confidence"] = np.round(confidences, 4)

    # 5. Save Enriched Output CSV
    if args.output:
        out_path = Path(args.output)
    else:
        timestamp_str = datetime.now().strftime("%Y%m%d_%H%M%S")
        out_path = DEFAULT_PREDICTIONS_DIR / f"predictions_{args.model}_{args.task}_{timestamp_str}.csv"

    out_path.parent.mkdir(parents=True, exist_ok=True)
    print(f"\n[5/5] Saving prediction results to: {out_path} ...")
    result_df.to_csv(out_path, index=False)
    out_size_mb = out_path.stat().st_size / (1024.0 * 1024.0)
    print(f"      Saved {len(result_df):,} rows ({out_size_mb:.2f} MB).")

    # Print Summary & Benchmark Report
    print("\n" + "=" * 75)
    print("                    PREDICTION & BENCHMARK SUMMARY")
    print("=" * 75)
    for tname, b in benchmarks.items():
        print(f"  Task: {tname.upper():12s} | Model: {args.model}")
        print(f"  - Total Inference Time : {b['elapsed_ms']:.2f} ms for {len(X):,} flows")
        print(f"  - Inference Latency    : {b['latency_us']:.3f} µs / flow")
        print(f"  - Processing Throughput: {b['throughput']:,.0f} flows / second")
        print("-" * 75)

    if "binary" in tasks_to_run:
        bin_counts = result_df["pred_label"].value_counts().to_dict()
        print("  Binary Predictions Breakdown:")
        for label, cnt in bin_counts.items():
            print(f"  - {label:15s}: {cnt:8,d} ({cnt / len(result_df) * 100:.2f}%)")

    if "multiclass" in tasks_to_run:
        multi_counts = result_df["pred_multiclass_label"].value_counts().to_dict()
        print("\n  Multiclass Predictions Breakdown:")
        for label, cnt in multi_counts.items():
            print(f"  - {label:15s}: {cnt:8,d} ({cnt / len(result_df) * 100:.2f}%)")
    print("=" * 75)

if __name__ == "__main__":
    main()

