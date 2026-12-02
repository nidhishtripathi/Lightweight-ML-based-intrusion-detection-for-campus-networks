#!/usr/bin/env python3
"""
train_multiclass.py – Sequential Multiclass Intrusion Detection Pipeline
Project: Lightweight ML-Based Intrusion Detection for Campus Networks

Scope & Methodology:
1. Evaluates all 5 verified attack/traffic classes present in the cleaned dataset:
   - 0: Benign
   - 1: DDoS
   - 2: DoS
   - 3: Spoofing
   - 4: Brute Force
   (Excludes unverified/unlabeled classes).
2. Uses the exact same pre-stratified splits (data/splits/) preserving identical train/val/test partitions:
   - Train: 438,674 flows (70%)
   - Val  : 94,002 flows (15%)
   - Test : 94,002 flows (15%)
3. Strictly prevents data leakage:
   - Standard flow metrics (63 candidate features from manifest)
   - Excludes all identifiers, constants, and collinear duplicates
   - Scalers fitted strictly on X_train inside sklearn Pipelines
4. Trains 3 models sequentially:
   - Step 1: Logistic Regression (Multinomial L2, balanced weights)
   - Step 2: Linear SVM (LinearSVC, One-vs-Rest, balanced weights)
   - Step 3: Random Forest (60 trees, max_depth=15, balanced weights)
5. Comprehensive Evaluation:
   - Overall Accuracy, Macro/Weighted Precision, Recall, F1
   - Per-class Precision, Recall, F1, FPR, Specificity
   - Training time, inference latency (µs/flow), throughput (flows/s)
   - Complete 5x5 confusion matrix for each model
6. Saves trained pipelines to models/multiclass/ and models/full/.
7. Exports detailed markdown report to reports/model_training/multiclass_classification_report.md.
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
from sklearn.linear_model import LogisticRegression
from sklearn.svm import LinearSVC
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report
)

# Paths
BASE_DIR = Path(__file__).resolve().parent.parent
SPLITS_DIR = BASE_DIR / "data" / "splits"
CONFIG_PATH = SPLITS_DIR / "split_config.json"
MODEL_FULL_DIR = BASE_DIR / "models" / "full"
MODEL_MULTI_DIR = BASE_DIR / "models" / "multiclass"
REPORT_DIR = BASE_DIR / "reports" / "model_training"

MODEL_FULL_DIR.mkdir(parents=True, exist_ok=True)
MODEL_MULTI_DIR.mkdir(parents=True, exist_ok=True)
REPORT_DIR.mkdir(parents=True, exist_ok=True)

# 5 Verified Classes in Cleaned Dataset
VERIFIED_CLASSES = ["Benign", "DDoS", "DoS", "Spoofing", "Brute Force"]
CLASS_TO_INT = {cls_name: idx for idx, cls_name in enumerate(VERIFIED_CLASSES)}
INT_TO_CLASS = {idx: cls_name for idx, cls_name in enumerate(VERIFIED_CLASSES)}

def calculate_multiclass_metrics(y_true, y_pred, elapsed_infer_sec: float) -> dict:
    total = len(y_true)
    acc = accuracy_score(y_true, y_pred)
    macro_prec = precision_score(y_true, y_pred, average="macro", zero_division=0)
    macro_rec = recall_score(y_true, y_pred, average="macro", zero_division=0)
    macro_f1 = f1_score(y_true, y_pred, average="macro", zero_division=0)
    
    weighted_prec = precision_score(y_true, y_pred, average="weighted", zero_division=0)
    weighted_rec = recall_score(y_true, y_pred, average="weighted", zero_division=0)
    weighted_f1 = f1_score(y_true, y_pred, average="weighted", zero_division=0)

    cm = confusion_matrix(y_true, y_pred, labels=list(range(len(VERIFIED_CLASSES))))
    
    per_class = {}
    for i, cname in enumerate(VERIFIED_CLASSES):
        tp = int(cm[i, i])
        fn = int(np.sum(cm[i, :]) - tp)
        fp = int(np.sum(cm[:, i]) - tp)
        tn = int(total - (tp + fn + fp))
        
        c_prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        c_rec = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        c_f1 = 2 * (c_prec * c_rec) / (c_prec + c_rec) if (c_prec + c_rec) > 0 else 0.0
        c_fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
        c_spec = tn / (tn + fp) if (tn + fp) > 0 else 0.0

        per_class[cname] = {
            "TP": tp, "FP": fp, "FN": fn, "TN": tn,
            "Support": int(np.sum(cm[i, :])),
            "Precision": float(c_prec),
            "Recall": float(c_rec),
            "F1": float(c_f1),
            "FPR": float(c_fpr),
            "Specificity": float(c_spec)
        }

    latency_us = (elapsed_infer_sec / total) * 1_000_000.0
    throughput = total / elapsed_infer_sec if elapsed_infer_sec > 0 else 0.0

    return {
        "Total_Samples": int(total),
        "Accuracy": float(acc),
        "Macro_Precision": float(macro_prec),
        "Macro_Recall": float(macro_rec),
        "Macro_F1": float(macro_f1),
        "Weighted_Precision": float(weighted_prec),
        "Weighted_Recall": float(weighted_rec),
        "Weighted_F1": float(weighted_f1),
        "Inference_Time_s": float(elapsed_infer_sec),
        "Latency_us_per_flow": float(latency_us),
        "Throughput_flows_per_sec": float(throughput),
        "Per_Class_Metrics": per_class,
        "Confusion_Matrix": cm.tolist()
    }

def main():
    print("=" * 80)
    print("  SEQUENTIAL MULTICLASS INTRUSION DETECTION (5 VERIFIED CLASSES)")
    print("=" * 80)

    # 1. Load split configuration
    with open(CONFIG_PATH, "r", encoding="utf-8") as f:
        config = json.load(f)
    feature_cols = config["feature_list"]
    print(f"[1/6] Loaded feature list: {len(feature_cols)} flow features.")
    print(f"      Target Classes: {VERIFIED_CLASSES}")

    # 2. Load existing pre-stratified splits (DO NOT ALTER DATA PARTITIONS)
    print("\n[2/6] Loading existing pre-stratified splits from data/splits/ ...")
    t0_load = time.time()
    train_df = pd.read_csv(SPLITS_DIR / "train.csv.gz", low_memory=False)
    val_df = pd.read_csv(SPLITS_DIR / "val.csv.gz", low_memory=False)
    test_df = pd.read_csv(SPLITS_DIR / "test.csv.gz", low_memory=False)
    print(f"      Splits loaded in {time.time() - t0_load:.2f}s:")
    print(f"      - Training   : {len(train_df):,} flows")
    print(f"      - Validation : {len(val_df):,} flows")
    print(f"      - Testing    : {len(test_df):,} flows")

    # Map string category_label to integer classes 0..4
    y_train = train_df["category_label"].map(CLASS_TO_INT).values.astype(int)
    y_val = val_df["category_label"].map(CLASS_TO_INT).values.astype(int)
    y_test = test_df["category_label"].map(CLASS_TO_INT).values.astype(int)

    X_train = train_df[feature_cols].astype(np.float32)
    X_val = val_df[feature_cols].astype(np.float32)
    X_test = test_df[feature_cols].astype(np.float32)

    # Display Class Distribution
    print("\n      Training Distribution across 5 Verified Classes:")
    train_counts = train_df["category_label"].value_counts()
    for cname in VERIFIED_CLASSES:
        cnt = train_counts.get(cname, 0)
        print(f"      - {cname:15s} (Class {CLASS_TO_INT[cname]}): {cnt:8,d} flows ({cnt/len(y_train)*100:6.2f}%)")

    # 3. Define Models to Train Sequentially
    models_to_train = [
        ("Logistic Regression", "logistic_regression", Pipeline([
            ("scaler", StandardScaler()),
            ("clf", LogisticRegression(
                max_iter=500,
                class_weight="balanced",
                random_state=42
            ))
        ])),
        ("Linear SVM", "linear_svm", Pipeline([
            ("scaler", StandardScaler()),
            ("clf", LinearSVC(
                max_iter=2000,
                class_weight="balanced",
                dual="auto",
                tol=1e-3,
                random_state=42
            ))
        ])),
        ("Random Forest", "random_forest", Pipeline([
            ("clf", RandomForestClassifier(
                n_estimators=60,
                max_depth=15,
                min_samples_split=10,
                min_samples_leaf=4,
                max_features="sqrt",
                class_weight="balanced",
                n_jobs=-1,
                random_state=42
            ))
        ]))
    ]

    all_test_metrics = {}
    all_val_metrics = {}

    # Sequential Training Loop
    for step_num, (display_name, file_key, pipeline) in enumerate(models_to_train, 1):
        print("\n" + "-" * 80)
        print(f"[{step_num+2}/6] Training Model {step_num}/3: {display_name} ...")
        print("-" * 80)

        tracemalloc.start()
        t0_fit = time.time()
        pipeline.fit(X_train, y_train)
        fit_time = time.time() - t0_fit
        mem_curr, mem_peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        print(f"      Training complete in {fit_time:.2f}s | Peak RAM: {mem_peak/(1024*1024):.1f} MB")

        # Save pipelines to both models/multiclass/ and models/full/
        save_path_multi = MODEL_MULTI_DIR / f"{file_key}.joblib"
        save_path_full = MODEL_FULL_DIR / f"{file_key}_multiclass.joblib"
        
        joblib.dump(pipeline, save_path_multi, compress=3)
        joblib.dump(pipeline, save_path_full, compress=3)
        file_size_kb = save_path_full.stat().st_size / 1024.0
        print(f"      Saved pipelines to:")
        print(f"      - {save_path_multi} ({file_size_kb:.1f} KB)")
        print(f"      - {save_path_full}")

        # Validation set evaluation
        t0_val = time.time()
        y_val_pred = pipeline.predict(X_val)
        val_time = time.time() - t0_val
        val_metrics = calculate_multiclass_metrics(y_val, y_val_pred, val_time)
        val_metrics["Train_Time_s"] = fit_time
        val_metrics["Model_Size_KB"] = file_size_kb
        all_val_metrics[display_name] = val_metrics

        # Test set evaluation
        _ = pipeline.predict(X_test.iloc[:500])  # Warmup
        t0_test = time.time()
        y_test_pred = pipeline.predict(X_test)
        test_time = time.time() - t0_test
        test_metrics = calculate_multiclass_metrics(y_test, y_test_pred, test_time)
        test_metrics["Train_Time_s"] = fit_time
        test_metrics["Model_Size_KB"] = file_size_kb
        all_test_metrics[display_name] = test_metrics

        print(f"\n      Test Results for {display_name}:")
        print(f"      - Accuracy: {test_metrics['Accuracy']*100:.2f}% | Macro F1: {test_metrics['Macro_F1']:.4f} | Weighted F1: {test_metrics['Weighted_F1']:.4f}")
        print(f"      - Latency: {test_metrics['Latency_us_per_flow']:.3f} µs/flow | Throughput: {test_metrics['Throughput_flows_per_sec']:,.0f} flows/s")
        print("      - Per-Class Recall (Detection Rate):")
        for cname in VERIFIED_CLASSES:
            pcm = test_metrics["Per_Class_Metrics"][cname]
            print(f"        * {cname:12s}: Precision={pcm['Precision']*100:5.2f}% | Recall={pcm['Recall']*100:5.2f}% | F1={pcm['F1']:.4f} | FPR={pcm['FPR']*100:5.2f}%")

    # 4. Save Multiclass Configuration
    multi_config = {
        "task": "multiclass_intrusion_detection",
        "verified_classes": VERIFIED_CLASSES,
        "class_mapping": CLASS_TO_INT,
        "unverified_classes_excluded": ["Mirai", "Web-based", "Recon"],
        "feature_count": len(feature_cols),
        "split_sizes": {
            "train": len(train_df),
            "val": len(val_df),
            "test": len(test_df)
        },
        "models": {
            name: {
                "accuracy": m["Accuracy"],
                "macro_f1": m["Macro_F1"],
                "weighted_f1": m["Weighted_F1"],
                "latency_us": m["Latency_us_per_flow"],
                "throughput": m["Throughput_flows_per_sec"],
                "train_time_s": m["Train_Time_s"],
                "model_size_kb": m["Model_Size_KB"]
            }
            for name, m in all_test_metrics.items()
        }
    }
    with open(MODEL_MULTI_DIR / "multiclass_config.json", "w", encoding="utf-8") as f:
        json.dump(multi_config, f, indent=2)

    # 5. Export Comprehensive Markdown Report
    print("\n[6/6] Generating Comprehensive Multiclass Evaluation Report ...")
    report_path = REPORT_DIR / "multiclass_classification_report.md"
    
    with open(report_path, "w", encoding="utf-8") as f:
        f.write("# Multiclass Intrusion Detection Evaluation Report (5 Verified Classes)\n\n")
        f.write(f"**Date:** {pd.Timestamp.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"**Dataset Partitioning:** Identical 70/15/15 Stratified Split (Train: `438,674`, Val: `94,002`, Test: `94,002`)\n")
        f.write(f"**Features Evaluated:** {len(feature_cols)} Lightweight Flow Metrics\n\n")

        f.write("## 1. Verified Class Taxonomy & Provenance\n")
        f.write("Strictly evaluated on the 5 verified classes present in the cleaned CIC IoT-DIAD 2024 dataset. Unverified classes (`Mirai`, `Web-based`, `Recon`) were excluded.\n\n")
        f.write("| Class ID | Class Name | Category Description | Training Flows (70%) | Testing Flows (15%) |\n")
        f.write("| :---: | :--- | :--- | :---: | :---: |\n")
        for i, cname in enumerate(VERIFIED_CLASSES):
            f.write(f"| **{i}** | **{cname}** | Verified ground-truth capture prefix | {train_counts.get(cname,0):,} ({(train_counts.get(cname,0)/len(y_train))*100:.2f}%) | {all_test_metrics['Random Forest']['Per_Class_Metrics'][cname]['Support']:,} |\n")

        f.write("\n## 2. Multi-Model Benchmark Comparison (Held-Out Test Set: `94,002` flows)\n\n")
        f.write("| Model Architecture | Accuracy (%) | Macro F1 | Weighted F1 | Macro Precision (%) | Macro Recall (%) | Latency (µs/flow) | Throughput (flows/s) | Training Time (s) | Model Size |\n")
        f.write("| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |\n")
        for name, m in all_test_metrics.items():
            f.write(f"| **{name}** | **{m['Accuracy']*100:.2f}%** | **{m['Macro_F1']:.4f}** | **{m['Weighted_F1']:.4f}** | {m['Macro_Precision']*100:.2f}% | {m['Macro_Recall']*100:.2f}% | {m['Latency_us_per_flow']:.3f} µs | {m['Throughput_flows_per_sec']:,.0f} | {m['Train_Time_s']:.2f} s | {m['Model_Size_KB']/1024.0:.2f} MB |\n")

        f.write("\n## 3. Detailed Per-Class Breakdown (Held-Out Test Set)\n\n")
        for name, m in all_test_metrics.items():
            f.write(f"### {name}\n")
            f.write("| Class Name | Support | Precision (%) | Recall / DR (%) | F1-Score | Specificity (%) | FPR (%) |\n")
            f.write("| :--- | :---: | :---: | :---: | :---: | :---: | :---: |\n")
            for cname in VERIFIED_CLASSES:
                pcm = m["Per_Class_Metrics"][cname]
                f.write(f"| **{cname}** | {pcm['Support']:,} | {pcm['Precision']*100:.2f}% | {pcm['Recall']*100:.2f}% | {pcm['F1']:.4f} | {pcm['Specificity']*100:.2f}% | {pcm['FPR']*100:.3f}% |\n")
            f.write("\n")

        f.write("## 4. Confusion Matrices (5x5, Row = Actual, Column = Predicted)\n\n")
        for name, m in all_test_metrics.items():
            f.write(f"### {name} Confusion Matrix\n")
            f.write("| Actual \\ Predicted | " + " | ".join(VERIFIED_CLASSES) + " |\n")
            f.write("| :--- | " + " | ".join([":---:"] * len(VERIFIED_CLASSES)) + " |\n")
            cm_mat = m["Confusion_Matrix"]
            for i, r_name in enumerate(VERIFIED_CLASSES):
                row_str = " | ".join([f"{cm_mat[i][j]:,}" for j in range(len(VERIFIED_CLASSES))])
                f.write(f"| **{r_name}** | {row_str} |\n")
            f.write("\n")

        f.write("## 5. Saved Pipeline Artifacts\n")
        f.write("- **Random Forest:** [`models/full/random_forest_multiclass.joblib`](file:///{str(MODEL_FULL_DIR / 'random_forest_multiclass.joblib').replace(chr(92), '/')})\n")
        f.write("- **Linear SVM:** [`models/full/linear_svm_multiclass.joblib`](file:///{str(MODEL_FULL_DIR / 'linear_svm_multiclass.joblib').replace(chr(92), '/')})\n")
        f.write("- **Logistic Regression:** [`models/full/logistic_regression_multiclass.joblib`](file:///{str(MODEL_FULL_DIR / 'logistic_regression_multiclass.joblib').replace(chr(92), '/')})\n")
        f.write("- **Configuration:** [`models/multiclass/multiclass_config.json`](file:///{str(MODEL_MULTI_DIR / 'multiclass_config.json').replace(chr(92), '/')})\n")

    print(f"Report successfully saved to: {report_path}")
    print("\nMulticlass Intrusion Detection Training & Evaluation Completed Successfully!")

if __name__ == "__main__":
    main()

