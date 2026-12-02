#!/usr/bin/env python3
"""
train_binary.py – Binary Intrusion Detection Training & Evaluation Pipeline
Project: Lightweight ML-Based Intrusion Detection for Campus Networks

Features:
1. Loads pre-stratified splits (train.csv.gz, val.csv.gz, test.csv.gz) from data/splits/.
2. Prevents data leakage:
   - Evaluates strictly using candidate flow features (no identifiers, constants, or redundant features).
   - Preprocessing pipelines (e.g. StandardScaler) are fitted STRICTLY on X_train.
   - Validation set used for model checkpointing / hyperparameter evaluation.
   - Final unbiased metrics reported on held-out test set.
3. Trains lightweight models designed for high-throughput campus network deployment:
   - Logistic Regression (L2 regularized, fast linear boundary)
   - Linear SVM (LinearSVC, maximum-margin separation)
   - Decision Tree (interpretable, zero-scaling, ultra-low latency)
   - Random Forest (robust non-linear ensemble)
4. Saves trained pipelines under models/binary/.
5. Generates comprehensive markdown report under reports/model_training/binary_classification_report.md.
"""

import time
import json
import argparse
from pathlib import Path
import pandas as pd
import numpy as np
import joblib

from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.linear_model import LogisticRegression
from sklearn.svm import LinearSVC
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    confusion_matrix,
    classification_report
)

BASE_DIR = Path(__file__).resolve().parent.parent
SPLITS_DIR = BASE_DIR / "data" / "splits"
CONFIG_PATH = SPLITS_DIR / "split_config.json"
MODEL_DIR = BASE_DIR / "models" / "binary"
REPORT_DIR = BASE_DIR / "reports" / "model_training"

MODEL_DIR.mkdir(parents=True, exist_ok=True)
REPORT_DIR.mkdir(parents=True, exist_ok=True)

def parse_args():
    parser = argparse.ArgumentParser(description="Train lightweight binary IDS classifiers")
    parser.add_argument("--subsample", type=int, default=None,
                        help="Optional training subsample for ultra-fast dry runs (e.g. 50000)")
    parser.add_argument("--rf-trees", type=int, default=50, help="Number of trees in Random Forest (default: 50)")
    return parser.parse_args()

def evaluate_predictions(name: str, y_true, y_pred, y_prob, inference_ms_per_flow: float) -> dict:
    acc = accuracy_score(y_true, y_pred)
    prec = precision_score(y_true, y_pred, zero_division=0)
    rec = recall_score(y_true, y_pred, zero_division=0)
    f1 = f1_score(y_true, y_pred, zero_division=0)
    macro_f1 = f1_score(y_true, y_pred, average="macro", zero_division=0)
    
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred).ravel()
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0
    specificity = tn / (tn + fp) if (tn + fp) > 0 else 0.0

    roc_auc = roc_auc_score(y_true, y_prob) if y_prob is not None else float("nan")

    return {
        "Model": name,
        "Accuracy": acc,
        "Precision": prec,
        "Recall": rec,
        "Specificity": specificity,
        "FPR": fpr,
        "FNR": fnr,
        "F1": f1,
        "Macro_F1": macro_f1,
        "ROC_AUC": roc_auc,
        "Latency_us_per_flow": inference_ms_per_flow * 1000.0,
        "Confusion_Matrix": {"TN": int(tn), "FP": int(fp), "FN": int(fn), "TP": int(tp)}
    }

def main():
    args = parse_args()
    print("=== Training Lightweight Binary Intrusion Detection Classifiers ===")
    
    # 1. Load configuration and feature list
    if not CONFIG_PATH.exists():
        raise FileNotFoundError(f"Split configuration not found at {CONFIG_PATH}. Run prepare_binary_splits.py first.")
    
    with open(CONFIG_PATH, "r", encoding="utf-8") as f:
        config = json.load(f)
    
    feature_cols = config["feature_list"]
    print(f"Loaded feature list: {len(feature_cols)} flow metrics")

    # 2. Load Splits
    print("Loading pre-stratified splits from data/splits/...")
    train_df = pd.read_csv(SPLITS_DIR / "train.csv.gz", low_memory=False)
    val_df = pd.read_csv(SPLITS_DIR / "val.csv.gz", low_memory=False)
    test_df = pd.read_csv(SPLITS_DIR / "test.csv.gz", low_memory=False)

    print(f"Train split: {len(train_df):,} rows")
    print(f"Val split  : {len(val_df):,} rows")
    print(f"Test split : {len(test_df):,} rows")

    if args.subsample and args.subsample < len(train_df):
        print(f"Subsampling training set to {args.subsample:,} rows for fast run...")
        train_df = train_df.sample(n=args.subsample, random_state=42)

    # 3. Separate features X and binary target y
    X_train = train_df[feature_cols].copy()
    y_train = train_df["target_binary"].astype(int).values

    X_val = val_df[feature_cols].copy()
    y_val = val_df["target_binary"].astype(int).values

    X_test = test_df[feature_cols].copy()
    y_test = test_df["target_binary"].astype(int).values

    # Clean numeric format
    X_train = X_train.astype(np.float32)
    X_val = X_val.astype(np.float32)
    X_test = X_test.astype(np.float32)

    # 4. Define candidate lightweight models
    models = {
        "LogisticRegression": Pipeline([
            ("scaler", StandardScaler()),
            ("clf", LogisticRegression(max_iter=300, class_weight="balanced", random_state=42, n_jobs=-1))
        ]),
        "LinearSVM": Pipeline([
            ("scaler", StandardScaler()),
            ("clf", LinearSVC(max_iter=2000, class_weight="balanced", random_state=42))
        ]),
        "DecisionTree": Pipeline([
            ("clf", DecisionTreeClassifier(max_depth=12, class_weight="balanced", random_state=42))
        ]),
        "RandomForest": Pipeline([
            ("clf", RandomForestClassifier(n_estimators=args.rf_trees, max_depth=15, class_weight="balanced",
                                           random_state=42, n_jobs=-1))
        ])
    }

    val_results = []
    test_results = []

    for name, pipeline in models.items():
        print(f"\n--- Training {name} ---")
        t0 = time.time()
        pipeline.fit(X_train, y_train)
        train_time = time.time() - t0
        print(f"Fitted in {train_time:.2f}s")

        # Save model
        model_out = MODEL_DIR / f"{name.lower()}.joblib"
        joblib.dump(pipeline, model_out)
        model_size_mb = model_out.stat().st_size / (1024 * 1024)
        print(f"Saved model to {model_out.name} ({model_size_mb:.2f} MB)")

        # Validation evaluation
        t_val0 = time.time()
        y_val_pred = pipeline.predict(X_val)
        val_duration = time.time() - t_val0
        val_ms = (val_duration / len(X_val)) * 1000.0
        
        y_val_prob = None
        if hasattr(pipeline.named_steps["clf"], "predict_proba"):
            y_val_prob = pipeline.predict_proba(X_val)[:, 1]
        elif hasattr(pipeline.named_steps["clf"], "decision_function"):
            y_val_prob = pipeline.decision_function(X_val)

        val_metrics = evaluate_predictions(name, y_val, y_val_pred, y_val_prob, val_ms)
        val_metrics["TrainTime_s"] = train_time
        val_metrics["ModelSize_MB"] = model_size_mb
        val_results.append(val_metrics)
        print(f"Val Accuracy: {val_metrics['Accuracy']*100:.2f}%, F1: {val_metrics['F1']:.4f}, FPR: {val_metrics['FPR']*100:.3f}%")

        # Test evaluation
        t_test0 = time.time()
        y_test_pred = pipeline.predict(X_test)
        test_duration = time.time() - t_test0
        test_ms = (test_duration / len(X_test)) * 1000.0

        y_test_prob = None
        if hasattr(pipeline.named_steps["clf"], "predict_proba"):
            y_test_prob = pipeline.predict_proba(X_test)[:, 1]
        elif hasattr(pipeline.named_steps["clf"], "decision_function"):
            y_test_prob = pipeline.decision_function(X_test)

        test_metrics = evaluate_predictions(name, y_test, y_test_pred, y_test_prob, test_ms)
        test_metrics["TrainTime_s"] = train_time
        test_metrics["ModelSize_MB"] = model_size_mb
        test_results.append(test_metrics)
        print(f"Test Accuracy: {test_metrics['Accuracy']*100:.2f}%, F1: {test_metrics['F1']:.4f}, FPR: {test_metrics['FPR']*100:.3f}%")

    # 5. Generate Markdown Report
    report_file = REPORT_DIR / "binary_classification_report.md"
    print(f"\nWriting evaluation report to {report_file}...")

    with open(report_file, "w", encoding="utf-8") as f:
        f.write("# Binary Intrusion Detection Model Evaluation Report\n\n")
        f.write(f"**Date:** {pd.Timestamp.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"**Dataset:** CIC IoT-DIAD 2024 (Stratified Prepared Dataset)\n")
        f.write(f"**Features:** {len(feature_cols)} Lightweight Flow Metrics\n\n")

        f.write("## 1. Dataset Partitioning (Zero Data Leakage)\n")
        f.write(f"- **Training Set:** {len(train_df):,} flows (70.0%)\n")
        f.write(f"- **Validation Set:** {len(val_df):,} flows (15.0%)\n")
        f.write(f"- **Testing Set:** {len(test_df):,} flows (15.0%)\n")
        f.write(f"- **Target Mapping:** Benign = 0 ({config['splits']['train']['binary_distribution']['0_benign_pct']}%), Attack = 1 ({config['splits']['train']['binary_distribution']['1_attack_pct']}%)\n\n")

        f.write("## 2. Test Set Performance Comparison\n\n")
        f.write("| Model | Accuracy (%) | Precision (%) | Recall (DR %) | Specificity (%) | FPR (%) | F1-Score | Latency (µs/flow) | Model Size (MB) |\n")
        f.write("| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |\n")
        for r in test_results:
            f.write(f"| **{r['Model']}** | {r['Accuracy']*100:.2f}% | {r['Precision']*100:.2f}% | {r['Recall']*100:.2f}% | {r['Specificity']*100:.2f}% | {r['FPR']*100:.3f}% | {r['F1']:.4f} | {r['Latency_us_per_flow']:.2f} µs | {r['ModelSize_MB']:.2f} MB |\n")

        f.write("\n## 3. Validation Set Performance Comparison\n\n")
        f.write("| Model | Accuracy (%) | Precision (%) | Recall (DR %) | FPR (%) | F1-Score | Train Time (s) |\n")
        f.write("| :--- | :---: | :---: | :---: | :---: | :---: | :---: |\n")
        for r in val_results:
            f.write(f"| **{r['Model']}** | {r['Accuracy']*100:.2f}% | {r['Precision']*100:.2f}% | {r['Recall']*100:.2f}% | {r['FPR']*100:.3f}% | {r['F1']:.4f} | {r['TrainTime_s']:.2f}s |\n")

        f.write("\n## 4. Confusion Matrices (Held-out Test Set)\n\n")
        for r in test_results:
            cm = r["Confusion_Matrix"]
            f.write(f"### {r['Model']}\n")
            f.write(f"- **True Negatives (Benign correctly identified):** {cm['TN']:,}\n")
            f.write(f"- **False Positives (Benign misclassified as Attack):** {cm['FP']:,}\n")
            f.write(f"- **False Negatives (Attacks missed):** {cm['FN']:,}\n")
            f.write(f"- **True Positives (Attacks detected):** {cm['TP']:,}\n\n")

        f.write("---\n")
        f.write("*All models exported to `models/binary/*.joblib`. All scalers fitted strictly on training data.* \n")

    print(f"Training and evaluation complete! Report saved to {report_file}")

if __name__ == "__main__":
    main()

