#!/usr/bin/env python3
"""
prepare_binary_splits.py – Stratified Train/Val/Test Splitting & Leakage Prevention
Project: Lightweight ML-Based Intrusion Detection for Campus Networks

Features:
1. Loads prepared dataset (data/feature_prepared/model_ready_feature_dataset.csv.gz or 100k sample).
2. Explicitly enforces binary target mapping:
   - Benign -> 0
   - All verified attack classes (DDoS, DoS, Spoofing, Brute Force, etc.) -> 1
3. Prevents data leakage:
   - Isolates identifiers (Flow ID, IPs, Ports, Timestamp, source_file, original_label, category_label, target_multiclass)
   - Excludes constant (zero-variance) and redundant multicollinear features
   - Retains 63 lightweight flow features defined in feature_manifest.json
4. Executes stratified splitting:
   - Stratified by category_label to preserve both binary balance and individual attack sub-type proportions
   - Default split ratio: 70% Train, 15% Validation, 15% Test
5. Saves compressed split datasets to data/splits/ and writes configuration metadata to data/splits/split_config.json.
"""

import os
import json
import argparse
from datetime import datetime
from pathlib import Path
import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split

BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_DATASET = BASE_DIR / "data" / "feature_prepared" / "model_ready_feature_dataset.csv.gz"
SAMPLE_DATASET = BASE_DIR / "data" / "feature_prepared" / "model_ready_sample_100k.csv"
MANIFEST_PATH = BASE_DIR / "data" / "feature_prepared" / "feature_manifest.json"
MAPPINGS_PATH = BASE_DIR / "data" / "feature_prepared" / "label_mappings.json"
SPLITS_DIR = BASE_DIR / "data" / "splits"

SPLITS_DIR.mkdir(parents=True, exist_ok=True)

def parse_args():
    parser = argparse.ArgumentParser(description="Stratified dataset splitter for binary intrusion detection")
    parser.add_argument("--dataset", type=str, default=str(DEFAULT_DATASET),
                        help="Path to prepared dataset CSV or CSV.GZ (defaults to full prepared dataset)")
    parser.add_argument("--use-sample", action="store_true",
                        help="Force using the 100k sample dataset instead of full prepared dataset")
    parser.add_argument("--train-ratio", type=float, default=0.70, help="Training split ratio (default: 0.70)")
    parser.add_argument("--val-ratio", type=float, default=0.15, help="Validation split ratio (default: 0.15)")
    parser.add_argument("--test-ratio", type=float, default=0.15, help="Test split ratio (default: 0.15)")
    parser.add_argument("--random-state", type=int, default=42, help="Random seed for reproducibility (default: 42)")
    return parser.parse_args()

def verify_and_map_binary(df: pd.DataFrame, mappings: dict) -> pd.Series:
    """Ensure exact binary mapping: Benign -> 0, all attack classes -> 1."""
    binary_map = mappings["binary_classification"]["categories_mapped"]
    
    if "category_label" in df.columns:
        y_binary = df["category_label"].map(binary_map)
        if y_binary.isna().any():
            unmapped = df.loc[y_binary.isna(), "category_label"].unique()
            raise ValueError(f"Found unmapped category labels: {unmapped}")
        y_binary = y_binary.astype(int)
    elif "target_binary" in df.columns:
        y_binary = df["target_binary"].astype(int)
    else:
        raise KeyError("Neither 'category_label' nor 'target_binary' found in dataset columns.")
    
    return y_binary

def calculate_split_stats(df: pd.DataFrame) -> dict:
    total = len(df)
    bin_counts = df["target_binary"].value_counts().to_dict()
    cat_counts = df["category_label"].value_counts().to_dict() if "category_label" in df.columns else {}
    
    return {
        "total_rows": int(total),
        "binary_distribution": {
            "0_benign": int(bin_counts.get(0, 0)),
            "0_benign_pct": round(float(bin_counts.get(0, 0)) / total * 100, 2) if total else 0.0,
            "1_attack": int(bin_counts.get(1, 0)),
            "1_attack_pct": round(float(bin_counts.get(1, 0)) / total * 100, 2) if total else 0.0,
        },
        "category_distribution": {str(k): int(v) for k, v in cat_counts.items()}
    }

def main():
    args = parse_args()
    
    # Validate ratios
    ratio_sum = args.train_ratio + args.val_ratio + args.test_ratio
    if not np.isclose(ratio_sum, 1.0):
        raise ValueError(f"Split ratios must sum to 1.0 (got {ratio_sum:.4f})")

    # Select dataset
    dataset_path = Path(SAMPLE_DATASET if args.use_sample else args.dataset)
    if not dataset_path.exists():
        if SAMPLE_DATASET.exists():
            print(f"Warning: {dataset_path} not found. Falling back to sample: {SAMPLE_DATASET}")
            dataset_path = SAMPLE_DATASET
        else:
            raise FileNotFoundError(f"Prepared dataset not found at {dataset_path}")

    print(f"=== Binary Classification Dataset Preparation & Splitting ===")
    print(f"Loading prepared dataset from: {dataset_path}")
    df = pd.read_csv(dataset_path, low_memory=False)
    print(f"Loaded dataset: {df.shape[0]:,} rows, {df.shape[1]} columns")

    # Load manifest and mappings
    with open(MANIFEST_PATH, "r", encoding="utf-8") as f:
        manifest = json.load(f)
    with open(MAPPINGS_PATH, "r", encoding="utf-8") as f:
        mappings = json.load(f)

    # 1. Enforce Binary Mapping
    y_binary = verify_and_map_binary(df, mappings)
    df["target_binary"] = y_binary

    # 2. Prevent Data Leakage: Verify and select clean feature columns
    candidate_features = manifest["candidate_features_lightweight"]
    available_features = [c for c in candidate_features if c in df.columns]
    
    excluded_identifiers = manifest["identifiers_excluded"]["columns"] + [
        "source_file", "original_label", "target_multiclass"
    ]
    excluded_constants = manifest["constant_features_dropped"]["columns"]
    excluded_redundant = manifest["redundant_features_dropped"]["columns"]

    print(f"Selected candidate features: {len(available_features)} flow metrics")
    print(f"Excluded identifiers: {len(excluded_identifiers)} columns")
    print(f"Excluded zero-variance constants: {len(excluded_constants)} columns")
    print(f"Excluded redundant duplicates: {len(excluded_redundant)} columns")

    # Columns to save in splits (features + verified labels for tracking)
    columns_to_keep = available_features + ["target_binary", "category_label"]

    df_clean = df[columns_to_keep].copy()

    # Ensure no NaN / Infs in features
    for col in ["Flow Bytes/s", "Flow Packets/s"]:
        if col in df_clean.columns:
            df_clean[col] = pd.to_numeric(df_clean[col], errors="coerce").replace([np.inf, -np.inf], np.nan)
            if df_clean[col].isna().any():
                med_val = df_clean[col].median()
                df_clean[col].fillna(med_val, inplace=True)
                print(f"Imputed missing {col} with median ({med_val:.4f})")

    # 3. Stratified Splitting
    stratify_col = "category_label" if "category_label" in df_clean.columns else "target_binary"
    print(f"Performing stratified splitting based on: '{stratify_col}'")
    print(f"Ratios: Train {args.train_ratio*100:.1f}% | Val {args.val_ratio*100:.1f}% | Test {args.test_ratio*100:.1f}%")

    # First split: Train vs Temp (Val + Test)
    temp_ratio = args.val_ratio + args.test_ratio
    train_df, temp_df = train_test_split(
        df_clean,
        test_size=temp_ratio,
        random_state=args.random_state,
        stratify=df_clean[stratify_col]
    )

    # Second split: Val vs Test
    val_relative_ratio = args.val_ratio / temp_ratio
    val_df, test_df = train_test_split(
        temp_df,
        test_size=(1.0 - val_relative_ratio),
        random_state=args.random_state,
        stratify=temp_df[stratify_col]
    )

    print(f"\nSplit sizes:")
    print(f"  Training set   : {len(train_df):10,d} rows ({len(train_df)/len(df_clean)*100:.2f}%)")
    print(f"  Validation set : {len(val_df):10,d} rows ({len(val_df)/len(df_clean)*100:.2f}%)")
    print(f"  Testing set    : {len(test_df):10,d} rows ({len(test_df)/len(df_clean)*100:.2f}%)")

    # 4. Save Splits
    train_path = SPLITS_DIR / "train.csv.gz"
    val_path = SPLITS_DIR / "val.csv.gz"
    test_path = SPLITS_DIR / "test.csv.gz"

    print(f"\nSaving compressed splits to {SPLITS_DIR}...")
    train_df.to_csv(train_path, index=False, compression="gzip")
    val_df.to_csv(val_path, index=False, compression="gzip")
    test_df.to_csv(test_path, index=False, compression="gzip")

    # 5. Build and Save Configuration Metadata
    config_metadata = {
        "metadata": {
            "created_at": datetime.now().isoformat(),
            "task": "binary_classification",
            "source_dataset": str(dataset_path.name),
            "random_state": args.random_state,
            "stratified_by": stratify_col,
            "target_mapping": {
                "0": "Benign",
                "1": "Attack (DDoS, DoS, Spoofing, Brute Force, Mirai, Web-based, Recon)"
            }
        },
        "split_ratios": {
            "train": args.train_ratio,
            "val": args.val_ratio,
            "test": args.test_ratio
        },
        "leakage_prevention": {
            "strict_feature_isolation": True,
            "feature_count": len(available_features),
            "excluded_identifiers": excluded_identifiers,
            "excluded_constant_features": excluded_constants,
            "excluded_redundant_features": excluded_redundant,
            "scaling_protocol": "Fit scaler / imputer strictly on X_train. Transform X_val and X_test without fitting."
        },
        "splits": {
            "train": {
                "file": train_path.name,
                "file_path": str(train_path),
                **calculate_split_stats(train_df)
            },
            "validation": {
                "file": val_path.name,
                "file_path": str(val_path),
                **calculate_split_stats(val_df)
            },
            "test": {
                "file": test_path.name,
                "file_path": str(test_path),
                **calculate_split_stats(test_df)
            }
        },
        "feature_list": available_features
    }

    config_path = SPLITS_DIR / "split_config.json"
    with open(config_path, "w", encoding="utf-8") as f:
        json.dump(config_metadata, f, indent=2)

    print(f"Saved configuration metadata to: {config_path}")
    print("\nDataset preparation and splitting complete!")

if __name__ == "__main__":
    main()

