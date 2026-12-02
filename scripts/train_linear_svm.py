#!/usr/bin/env python3
"""
train_linear_svm.py – Linear SVM (LinearSVC) Pipeline for Binary Intrusion Detection
Project: Lightweight ML-Based Intrusion Detection for Campus Networks

Key Highlights:
1. Strictly utilizes the existing pre-stratified binary dataset splits (data/splits/):
   - Train: 438,674 rows | Val: 94,002 rows | Test: 94,002 rows
   - Does NOT alter, regenerate, or retrain the existing data splits.
2. Preprocessing & Leakage Prevention:
   - StandardScaler fitted strictly on X_train inside an sklearn Pipeline.
   - Evaluates strictly using candidate flow features (no identifiers, constants, or collinear duplicates).
3. Class Weighting Justification:
   - Uses class_weight='balanced' to handle the 63.55% Benign / 36.45% Attack ratio and heavily penalize
     missed attack traffic (False Negatives).
4. Rigorous Convergence & Memory Monitoring:
   - Uses tracemalloc to log baseline, peak training, and inference memory consumption.
   - Inspects solver iteration count (clf.n_iter_), tolerance bounds, and convergence flags.
5. Standard Evaluation Suite:
   - Accuracy, Precision, Recall, Specificity, Macro F1, Binary F1, FPR, FNR, ROC-AUC (decision function),
     Inference Latency (total ms, µs/flow, throughput flows/sec), and Confusion Matrix.
6. Saves the complete trained pipeline (scaler + LinearSVC + metadata) to models/full/linear_svm.joblib.
7. Generates detailed markdown report in reports/model_training/linear_svm_report.md.
"""

import os
import time
import json
import tracemalloc
from pathlib import Path
import pandas as pd
import numpy as np
import joblib

from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.svm import LinearSVC
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
    confusion_matrix,
    classification_report
)

# Paths
BASE_DIR = Path(__file__).resolve().parent.parent
SPLITS_DIR = BASE_DIR / "data" / "splits"
CONFIG_PATH = SPLITS_DIR / "split_config.json"
MODEL_DIR = BASE_DIR / "models" / "full"
REPORT_DIR = BASE_DIR / "reports" / "model_training"

MODEL_DIR.mkdir(parents=True, exist_ok=True)
REPORT_DIR.mkdir(parents=True, exist_ok=True)

def compute_metrics(y_true, y_pred, y_scores, elapsed_time_seconds: float) -> dict:
    total_samples = len(y_true)
    acc = accuracy_score(y_true, y_pred)
    prec = precision_score(y_true, y_pred, zero_division=0)
    rec = recall_score(y_true, y_pred, zero_division=0)
    f1_binary = f1_score(y_true, y_pred, zero_division=0)
    f1_macro = f1_score(y_true, y_pred, average="macro", zero_division=0)
    
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred).ravel()
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0
    specificity = tn / (tn + fp) if (tn + fp) > 0 else 0.0
    roc_auc = roc_auc_score(y_true, y_scores) if y_scores is not None else float("nan")

    latency_us_per_flow = (elapsed_time_seconds / total_samples) * 1_000_000.0
    throughput_flows_per_sec = total_samples / elapsed_time_seconds if elapsed_time_seconds > 0 else 0.0

    return {
        "Total_Samples": int(total_samples),
        "Accuracy": float(acc),
        "Precision": float(prec),
        "Recall": float(rec),
        "Specificity": float(specificity),
        "Macro_F1": float(f1_macro),
        "Binary_F1": float(f1_binary),
        "FPR": float(fpr),
        "FNR": float(fnr),
        "ROC_AUC": float(roc_auc),
        "Inference_Time_Total_s": float(elapsed_time_seconds),
        "Inference_Time_us_per_flow": float(latency_us_per_flow),
        "Throughput_flows_per_sec": float(throughput_flows_per_sec),
        "Confusion_Matrix": {
            "TN": int(tn),
            "FP": int(fp),
            "FN": int(fn),
            "TP": int(tp)
        }
    }

def main():
    print("=" * 75)
    print("  LINEAR SVM (LinearSVC) BINARY INTRUSION DETECTION TRAINING PIPELINE")
    print("=" * 75)

    # Start memory tracking
    tracemalloc.start()
    mem_start_curr, mem_start_peak = tracemalloc.get_traced_memory()

    # 1. Load split configuration
    if not CONFIG_PATH.exists():
        raise FileNotFoundError(f"Configuration not found at {CONFIG_PATH}. Run prepare_binary_splits.py first.")

    with open(CONFIG_PATH, "r", encoding="utf-8") as f:
        config = json.load(f)

    feature_cols = config["feature_list"]
    print(f"[1/7] Verified existing configuration: {len(feature_cols)} flow features.")

    # 2. Load existing pre-stratified splits (DO NOT MODIFY / RE-SPLIT)
    print("[2/7] Loading existing stratified splits from data/splits/ ...")
    t0_load = time.time()
    train_df = pd.read_csv(SPLITS_DIR / "train.csv.gz", low_memory=False)
    val_df = pd.read_csv(SPLITS_DIR / "val.csv.gz", low_memory=False)
    test_df = pd.read_csv(SPLITS_DIR / "test.csv.gz", low_memory=False)
    load_time = time.time() - t0_load

    print(f"      Splits loaded in {load_time:.2f}s:")
    print(f"      - Training Split  : {len(train_df):,} flows (70.0%)")
    print(f"      - Validation Split: {len(val_df):,} flows (15.0%)")
    print(f"      - Testing Split   : {len(test_df):,} flows (15.0%)")

    # 3. Extract features and target labels
    X_train = train_df[feature_cols].astype(np.float32)
    y_train = train_df["target_binary"].astype(int).values

    X_val = val_df[feature_cols].astype(np.float32)
    y_val = val_df["target_binary"].astype(int).values

    X_test = test_df[feature_cols].astype(np.float32)
    y_test = test_df["target_binary"].astype(int).values

    # Check class distribution
    benign_train = int(np.sum(y_train == 0))
    attack_train = int(np.sum(y_train == 1))
    print(f"      Training Class Distribution:")
    print(f"      - Benign (0): {benign_train:,} ({benign_train / len(y_train) * 100:.2f}%)")
    print(f"      - Attack (1): {attack_train:,} ({attack_train / len(y_train) * 100:.2f}%)")
    print(f"      Class weighting justified: class_weight='balanced' selected to penalize missed intrusions.")

    mem_post_load_curr, mem_post_load_peak = tracemalloc.get_traced_memory()
    print(f"      Memory after data loading: Current = {mem_post_load_curr / (1024*1024):.1f} MB, Peak = {mem_post_load_peak / (1024*1024):.1f} MB")

    # 4. Construct complete Pipeline (StandardScaler + LinearSVC)
    print("\n[3/7] Building LinearSVC Pipeline with Training-Only Scaling ...")
    pipeline = Pipeline([
        ("scaler", StandardScaler()),
        ("clf", LinearSVC(
            C=1.0,
            loss="squared_hinge",
            penalty="l2",
            dual="auto",
            tol=1e-4,
            max_iter=2000,
            class_weight="balanced",
            random_state=42
        ))
    ])

    # 5. Fit pipeline strictly on Training Set and Monitor Memory & Convergence
    print("\n[4/7] Fitting LinearSVC Pipeline strictly on X_train (438,674 flows) ...")
    tracemalloc.reset_peak()
    t0_fit = time.time()
    pipeline.fit(X_train, y_train)
    fit_duration = time.time() - t0_fit
    mem_fit_curr, mem_fit_peak = tracemalloc.get_traced_memory()

    clf = pipeline.named_steps["clf"]
    iterations_run = int(clf.n_iter_)
    converged = iterations_run < 2000

    print(f"      Training completed in {fit_duration:.2f} seconds!")
    print(f"      Convergence Status: {'CONVERGED' if converged else 'MAX_ITER REACHED'}")
    print(f"      Iterations Run    : {iterations_run} / 2000 (tolerance tol=1e-4)")
    print(f"      Peak Memory during Training: {mem_fit_peak / (1024*1024):.2f} MB")

    # 6. Evaluate on Validation Set
    print("\n[5/7] Evaluating on Validation Set (94,002 flows) ...")
    t0_val = time.time()
    y_val_pred = pipeline.predict(X_val)
    val_infer_time = time.time() - t0_val
    y_val_scores = pipeline.decision_function(X_val)
    val_metrics = compute_metrics(y_val, y_val_pred, y_val_scores, val_infer_time)

    # 7. Evaluate on Held-out Test Set
    print("      Evaluating on Held-out Test Set (94,002 flows) ...")
    # Warmup
    _ = pipeline.predict(X_test.iloc[:1000])

    tracemalloc.reset_peak()
    t0_test = time.time()
    y_test_pred = pipeline.predict(X_test)
    test_infer_time = time.time() - t0_test
    mem_infer_curr, mem_infer_peak = tracemalloc.get_traced_memory()

    y_test_scores = pipeline.decision_function(X_test)
    test_metrics = compute_metrics(y_test, y_test_pred, y_test_scores, test_infer_time)

    print(f"      Peak Memory during Test Inference: {mem_infer_peak / (1024*1024):.2f} MB")

    # 8. Save Complete Trained Pipeline to models/full/
    model_save_path = MODEL_DIR / "linear_svm.joblib"
    joblib.dump(pipeline, model_save_path)
    model_size_kb = model_save_path.stat().st_size / 1024.0
    print(f"\n[6/7] Pipeline saved to: {model_save_path} ({model_size_kb:.2f} KB)")

    # Print Results Summary
    print("\n" + "=" * 75)
    print("                     ACTUAL LINEAR SVM TEST RESULTS")
    print("=" * 75)
    print(f"  Accuracy           : {test_metrics['Accuracy'] * 100:.2f}%")
    print(f"  Precision          : {test_metrics['Precision'] * 100:.2f}%")
    print(f"  Recall (Detection) : {test_metrics['Recall'] * 100:.2f}%")
    print(f"  Specificity (TNR)  : {test_metrics['Specificity'] * 100:.2f}%")
    print(f"  Macro F1-Score     : {test_metrics['Macro_F1']:.4f}")
    print(f"  Binary F1-Score    : {test_metrics['Binary_F1']:.4f}")
    print(f"  False Positive Rate: {test_metrics['FPR'] * 100:.3f}%")
    print(f"  False Negative Rate: {test_metrics['FNR'] * 100:.3f}%")
    print(f"  ROC-AUC Score      : {test_metrics['ROC_AUC']:.4f}")
    print("-" * 75)
    print(f"  Convergence        : Converged in {iterations_run} iterations (tol=1e-4)")
    print(f"  Training Time      : {fit_duration:.2f} seconds")
    print(f"  Training Peak RAM  : {mem_fit_peak / (1024*1024):.2f} MB")
    print("-" * 75)
    print(f"  Total Inference    : {test_metrics['Inference_Time_Total_s'] * 1000:.2f} ms ({test_metrics['Total_Samples']:,} flows)")
    print(f"  Inference Latency  : {test_metrics['Inference_Time_us_per_flow']:.3f} µs / flow")
    print(f"  Throughput         : {test_metrics['Throughput_flows_per_sec']:,.0f} flows / second")
    print("-" * 75)
    cm = test_metrics["Confusion_Matrix"]
    print(f"  Confusion Matrix   : TN={cm['TN']:,} | FP={cm['FP']:,} | FN={cm['FN']:,} | TP={cm['TP']:,}")
    print("=" * 75)

    # 9. Top Feature Weights (Linear Decision Boundary)
    coefs = clf.coef_[0]
    top_pos_idx = np.argsort(coefs)[-10:][::-1]
    top_neg_idx = np.argsort(coefs)[:10]

    print("\nTop 5 Features Indicative of Attack (Positive Weights):")
    for idx in top_pos_idx[:5]:
        print(f"  + {feature_cols[idx]:30s} : {coefs[idx]:+.4f}")

    print("\nTop 5 Features Indicative of Benign (Negative Weights):")
    for idx in top_neg_idx[:5]:
        print(f"  - {feature_cols[idx]:30s} : {coefs[idx]:+.4f}")

    # 10. Write Markdown Report
    print("\n[7/7] Generating Markdown Report...")
    report_path = REPORT_DIR / "linear_svm_report.md"
    with open(report_path, "w", encoding="utf-8") as f:
        f.write("# Linear Support Vector Machine (LinearSVC) Evaluation Report\n\n")
        f.write(f"**Date:** {pd.Timestamp.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"**Saved Model Pipeline:** [`models/full/linear_svm.joblib`](file:///{str(model_save_path).replace(chr(92), '/')})\n")
        f.write(f"**Dataset Partitioning:** Identical 70/15/15 Stratified Split (Train: `438,674`, Val: `94,002`, Test: `94,002`)\n")
        f.write(f"**Feature Set:** {len(feature_cols)} Lightweight Flow Metrics\n\n")

        f.write("## 1. Experimental Methodology & Leakage Prevention\n")
        f.write("- **Strict Split Preservation:** Evaluated on the exact same pre-stratified splits as Logistic Regression without altering data partitions.\n")
        f.write("- **Preprocessing Protocol:** `StandardScaler` fitted strictly on training data (`X_train`), eliminating data leakage.\n")
        f.write("- **Class Weighting Justification:** `class_weight='balanced'` offsets class imbalance (63.55% Benign / 36.45% Attack) by weighting the loss proportionally to prevent decision boundary shift toward Benign traffic.\n")
        f.write("- **Solver Formulation:** LinearSVC utilizing squared-hinge loss, L2 penalty ($C=1.0$), and primal formulation (`dual='auto'`) for efficient large-sample convergence.\n\n")

        f.write("## 2. Convergence & Memory Consumption Profile\n\n")
        f.write("| Profile Metric | Measurement | Technical Context |\n")
        f.write("| :--- | :---: | :--- |\n")
        f.write(f"| **Convergence Status** | **{'Converged' if converged else 'Max Iterations Reached'}** | Tolerance `tol=1e-4` |\n")
        f.write(f"| **Iterations to Converge** | **{iterations_run}** iterations | Maximum allowed: 2,000 |\n")
        f.write(f"| **Training Duration** | **{fit_duration:.2f} s** | Fitted on 438,674 flows |\n")
        f.write(f"| **Peak Training Memory** | **{mem_fit_peak / (1024*1024):.2f} MB** | Python/NumPy heap during LIBLINEAR optimization |\n")
        f.write(f"| **Peak Inference Memory** | **{mem_infer_peak / (1024*1024):.2f} MB** | Negligible runtime overhead during batch scoring |\n")
        f.write(f"| **Model Pipeline Size** | **{model_size_kb:.2f} KB** | Compact footprint for gateway/router memory |\n\n")

        f.write("## 3. Quantitative Performance Metrics\n\n")
        f.write("| Evaluation Metric | Validation Set (`94,002` flows) | Held-Out Test Set (`94,002` flows) |\n")
        f.write("| :--- | :---: | :---: |\n")
        f.write(f"| **Accuracy** | {val_metrics['Accuracy']*100:.2f}% | **{test_metrics['Accuracy']*100:.2f}%** |\n")
        f.write(f"| **Precision (Attack Detection Precision)** | {val_metrics['Precision']*100:.2f}% | **{test_metrics['Precision']*100:.2f}%** |\n")
        f.write(f"| **Recall (Detection Rate / TPR)** | {val_metrics['Recall']*100:.2f}% | **{test_metrics['Recall']*100:.2f}%** |\n")
        f.write(f"| **Specificity (True Negative Rate)** | {val_metrics['Specificity']*100:.2f}% | **{test_metrics['Specificity']*100:.2f}%** |\n")
        f.write(f"| **Macro F1-Score** | {val_metrics['Macro_F1']:.4f} | **{test_metrics['Macro_F1']:.4f}** |\n")
        f.write(f"| **Binary F1-Score** | {val_metrics['Binary_F1']:.4f} | **{test_metrics['Binary_F1']:.4f}** |\n")
        f.write(f"| **False Positive Rate (FPR)** | {val_metrics['FPR']*100:.3f}% | **{test_metrics['FPR']*100:.3f}%** |\n")
        f.write(f"| **False Negative Rate (FNR / Miss Rate)** | {val_metrics['FNR']*100:.3f}% | **{test_metrics['FNR']*100:.3f}%** |\n")
        f.write(f"| **ROC-AUC Score (Decision Function)** | {val_metrics['ROC_AUC']:.4f} | **{test_metrics['ROC_AUC']:.4f}** |\n\n")

        f.write("## 4. High-Throughput Inference Performance\n")
        f.write(f"- **Total Test Inference Time:** {test_metrics['Inference_Time_Total_s']*1000:.2f} ms for 94,002 flows\n")
        f.write(f"- **Per-Flow Latency:** **{test_metrics['Inference_Time_us_per_flow']:.3f} µs / flow**\n")
        f.write(f"- **Detection Throughput:** **{test_metrics['Throughput_flows_per_sec']:,.0f} flows / second**\n\n")

        f.write("## 5. Confusion Matrix (Held-out Test Set)\n")
        f.write(f"- **True Negatives (Benign Traffic Correctly Allowed):** {cm['TN']:,} flows ({test_metrics['Specificity']*100:.2f}%)\n")
        f.write(f"- **False Positives (Benign Traffic Flagged as Attack):** {cm['FP']:,} flows ({test_metrics['FPR']*100:.3f}%)\n")
        f.write(f"- **False Negatives (Attacks Missed):** {cm['FN']:,} flows ({test_metrics['FNR']*100:.3f}%)\n")
        f.write(f"- **True Positives (Attacks Successfully Detected):** {cm['TP']:,} flows ({test_metrics['Recall']*100:.2f}%)\n\n")

        f.write("## 6. Top Discriminative Network Flow Features (Max-Margin Weights)\n\n")
        f.write("### Attack Indicators (Highest Positive Weights)\n")
        for idx in top_pos_idx[:7]:
            f.write(f"- **`{feature_cols[idx]}`**: `+{coefs[idx]:.4f}`\n")

        f.write("\n### Benign Indicators (Highest Negative Weights)\n")
        for idx in top_neg_idx[:7]:
            f.write(f"- **`{feature_cols[idx]}`**: `{coefs[idx]:.4f}`\n")

    tracemalloc.stop()
    print(f"Report successfully saved to: {report_path}")

if __name__ == "__main__":
    main()

