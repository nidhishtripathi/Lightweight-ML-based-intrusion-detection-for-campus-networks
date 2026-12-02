# scripts/train_full.py
"""
Train three classifiers on the prepared binary dataset.
This script loads the pre-stratified splits from `data/splits/` (or prepared dataset),
extracts 63 lightweight feature columns (excluding identifiers and target columns),
trains Logistic Regression, Linear SVM, and Random Forest pipelines with training-only scaling,
evaluates on held-out test data, and saves the trained pipelines under `models/full/`.
A concise markdown report is written to `reports/model_training/full_report.md`.
"""

import time
import json
import pandas as pd
import numpy as np
from pathlib import Path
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
    roc_auc_score,
)
import joblib

# ---- Paths ----
BASE_DIR = Path(__file__).resolve().parents[1]
SPLITS_DIR = BASE_DIR / "data" / "splits"
CONFIG_PATH = SPLITS_DIR / "split_config.json"
MODEL_DIR = BASE_DIR / "models" / "full"
REPORT_PATH = BASE_DIR / "reports" / "model_training" / "full_report.md"

MODEL_DIR.mkdir(parents=True, exist_ok=True)
REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)

# ---- Load configuration and feature manifest ----
if not CONFIG_PATH.exists():
    raise FileNotFoundError(f"Split configuration not found at {CONFIG_PATH}. Please run prepare_binary_splits.py first.")

with open(CONFIG_PATH, "r", encoding="utf-8") as f:
    config = json.load(f)

feature_cols = config["feature_list"]
TARGET = "target_binary"
print(f"Loaded {len(feature_cols)} feature columns from split_config.json.")

# ---- Load pre-stratified splits ----
print(f"Loading pre-stratified train and test splits from {SPLITS_DIR} …")
train_df = pd.read_csv(SPLITS_DIR / "train.csv.gz", low_memory=False)
test_df = pd.read_csv(SPLITS_DIR / "test.csv.gz", low_memory=False)

print(f"Train rows: {train_df.shape[0]:,}, Test rows: {test_df.shape[0]:,}")

X_train = train_df[feature_cols].astype(np.float32)
y_train = train_df[TARGET].astype(int).values

X_test = test_df[feature_cols].astype(np.float32)
y_test = test_df[TARGET].astype(int).values

# ---- Helper to evaluate a model ----
def evaluate_model(name, model, X_test, y_test):
    # Warmup
    _ = model.predict(X_test.iloc[:500])
    
    start = time.time()
    y_pred = model.predict(X_test)
    duration = time.time() - start
    
    acc = accuracy_score(y_test, y_pred)
    prec = precision_score(y_test, y_pred, zero_division=0)
    rec = recall_score(y_test, y_pred, zero_division=0)
    f1_bin = f1_score(y_test, y_pred, zero_division=0)
    f1_mac = f1_score(y_test, y_pred, average="macro", zero_division=0)
    
    tn, fp, fn, tp = confusion_matrix(y_test, y_pred).ravel()
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0
    specificity = tn / (tn + fp) if (tn + fp) > 0 else 0.0

    return {
        "Model": name,
        "Accuracy": acc,
        "Precision": prec,
        "Recall": rec,
        "Specificity": specificity,
        "Macro_F1": f1_mac,
        "Binary_F1": f1_bin,
        "FPR": fpr,
        "FNR": fnr,
        "InferenceTime(ms)": duration * 1000,
        "Latency_us": (duration / len(X_test)) * 1_000_000,
        "ConfusionMatrix": {"TN": int(tn), "FP": int(fp), "FN": int(fn), "TP": int(tp)}
    }

results = []

# ---- 1. Logistic Regression ----
logreg_pipe = Pipeline([
    ("scaler", StandardScaler()),
    ("clf", LogisticRegression(max_iter=500, class_weight="balanced", random_state=42)),
])
print("Training Logistic Regression …")
t0 = time.time()
logreg_pipe.fit(X_train, y_train)
t_fit_lr = time.time() - t0
joblib.dump(logreg_pipe, MODEL_DIR / "logistic_regression.joblib")
print(f"Logistic Regression fitted in {t_fit_lr:.2f}s and saved.")
results.append(evaluate_model("LogisticRegression", logreg_pipe, X_test, y_test))

# ---- 2. Linear SVM (LinearSVC) ----
svm_pipe = Pipeline([
    ("scaler", StandardScaler()),
    ("clf", LinearSVC(max_iter=2000, class_weight="balanced", random_state=42)),
])
print("Training Linear SVM …")
t0 = time.time()
svm_pipe.fit(X_train, y_train)
t_fit_svm = time.time() - t0
joblib.dump(svm_pipe, MODEL_DIR / "linear_svm.joblib")
print(f"Linear SVM fitted in {t_fit_svm:.2f}s and saved.")
results.append(evaluate_model("LinearSVM", svm_pipe, X_test, y_test))

# ---- 3. Random Forest ----
rf_pipe = Pipeline([
    ("clf", RandomForestClassifier(n_estimators=50, max_depth=15, class_weight="balanced", random_state=42, n_jobs=-1)),
])
print("Training Random Forest …")
t0 = time.time()
rf_pipe.fit(X_train, y_train)
t_fit_rf = time.time() - t0
joblib.dump(rf_pipe, MODEL_DIR / "random_forest.joblib")
print(f"Random Forest fitted in {t_fit_rf:.2f}s and saved.")
results.append(evaluate_model("RandomForest", rf_pipe, X_test, y_test))

# ---- Write markdown report ----
with open(REPORT_PATH, "w", encoding="utf-8") as f:
    f.write("# Full Model Training Report\n\n")
    f.write(f"**Date:** {pd.Timestamp.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n")
    f.write(f"**Dataset:** 63 Lightweight Flow Features from CIC IoT-DIAD 2024\n")
    f.write(f"- Train set: {len(X_train):,} flows (70.0%)\n")
    f.write(f"- Test set: {len(X_test):,} flows (15.0%)\n\n")
    f.write("## Model Comparison (Binary Classification)\n\n")
    f.write("| Model | Accuracy (%) | Precision (%) | Recall (%) | Macro F1 | Binary F1 | FPR (%) | FNR (%) | Latency (µs/flow) |\n")
    f.write("| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |\n")
    for r in results:
        f.write(
            f"| **{r['Model']}** | {r['Accuracy']*100:.2f}% | {r['Precision']*100:.2f}% | {r['Recall']*100:.2f}% | {r['Macro_F1']:.4f} | {r['Binary_F1']:.4f} | {r['FPR']*100:.3f}% | {r['FNR']*100:.3f}% | {r['Latency_us']:.3f} µs |\n"
        )
    f.write("\n---\n")
    f.write("*All models saved in `models/full/`.*\n")

print("Full training complete. Report written to", REPORT_PATH)
