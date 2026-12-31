# CampusGuard 98 — Lightweight ML-Based Intrusion Detection for Campus Networks

![Theme](https://img.shields.io/badge/Theme-Windows%2095%2F98%20Retro%20SOC-008080?style=flat-square)
![Frontend](https://img.shields.io/badge/Frontend-React%2019%20%2B%20Vite%208%20%2B%20Tailwind%20v4-000080?style=flat-square)
![Backend](https://img.shields.io/badge/Backend-Python%203%20(stdlib%20http.server)-1084d0?style=flat-square)
![Dataset](https://img.shields.io/badge/Dataset-CIC%20IoT--DIAD%202024-10b981?style=flat-square)
![Best%20Model](https://img.shields.io/badge/Random%20Forest-93.74%25%20Binary%20Acc-ef4444?style=flat-square)

**CampusGuard 98** is a lightweight, machine-learning-based **Intrusion Detection System (IDS)** designed for campus networks, combining real-time network traffic capture, live threat probing, multi-tier ML inference (binary and 5-class multiclass), and an authentic **Windows 95/98 retro SOC workstation** dashboard.

---

## Table of Contents

- [Overview & Key Features](#overview--key-features)
- [System Architecture](#system-architecture)
- [Tech Stack](#tech-stack)
- [UI Theme & Color Palette](#ui-theme--color-palette)
- [Dashboard Applications (10 Programs)](#dashboard-applications-10-programs)
- [Dataset & Feature Engineering](#dataset--feature-engineering)
- [ML Models & Benchmark Results](#ml-models--benchmark-results)
- [Backend REST API & Live Capture](#backend-rest-api--live-capture)
- [Traffic Generators & Packet Injector Tools](#traffic-generators--packet-injector-tools)
- [Repository Structure](#repository-structure)
- [Getting Started](#getting-started)
- [Training & Reproducibility Scripts](#training--reproducibility-scripts)

---

## Overview & Key Features

- **Tiered Lightweight ML Defense**
  - **Edge / Wire-Rate Pre-Filter:** Decision Tree (`0.28 µs` latency, `0.25 MB` benchmark size, `92.60%` accuracy) for boundary switches & SmartNICs.
  - **Low-Power Gateway Tier:** Linear SVM (`0.49 µs`, `~4.5 KB`) & Logistic Regression (`0.47 µs`, `~4.6 KB`).
  - **Core SOC Deep Inspection:** Random Forest (`93.74%` binary accuracy, `97.32%` precision, `1.344%` FPR; `91.01%` 5-class multiclass accuracy).
- **Zero-Dependency Python Live Backend:** `backend/live_server.py` runs purely on Python's standard library `http.server` with threaded raw TCP socket honeypot monitoring on port `8888` and REST API on port `8000`.
- **Real-Time Probe & Attack Testing:** Execute live HTTP, multi-port TCP SYN scan, UDP DNS burst, and Slowloris DoS probes—or send real cross-device packets from another laptop on the same Wi-Fi/LAN using the included Python and C# packet injectors.
- **Authentic Retro Windows 95/98 GUI:** Beveled 3D windows, gradient active title bars, custom SVG pixel cursors, Minesweeper-style LED 7-segment counters, retro taskbar with Start menu, 4 switchable wallpapers, and a built-in Minesweeper modal & Virus Alert popup.
- **Strict Leakage-Free ML Pipeline:** Drops flow identifiers (`Flow ID`, `Src IP`, `Dst IP`, ports, `Timestamp`), zero-variance flags, and collinear duplicates before stratified 70/15/15 splitting.

---

## System Architecture

```mermaid
flowchart LR
    subgraph Sources["Traffic Sources"]
        A["External Laptop / LAN<br/>(external_packet_sender.py / Packet_Injector.cs)"]
        B["Live Probes<br/>(HTTP, SYN Scan, DNS Burst, Slowloris)"]
        C["CIC IoT-DIAD 2024<br/>(Held-Out Test Split: 94,002 flows)"]
    end

    subgraph Backend["Python Live IDS Engine (backend/live_server.py)"]
        D["HTTP REST Server<br/>:8000 (/api/*, /ping, /attack)"]
        E["Raw TCP Honeypot<br/>:8888"]
        F["63-Feature Extraction<br/>& Sanitization"]
        G["Joblib ML Pipelines<br/>(models/full/)"]
    end

    subgraph Frontend["CampusGuard 98 SOC (React 19 + Vite)"]
        H["AppContext<br/>(Live Polling + Telemetry Fallback)"]
        I["10 Retro OS Programs<br/>(Dashboard, Live Network, Matrix, Lab...)"]
    end

    A --> D
    A --> E
    B --> D
    C --> H
    D --> F --> G --> D
    E --> F
    D <-->|"JSON REST"| H
    H --> I
```

---

## Tech Stack

| Layer | Technologies |
| :--- | :--- |
| **Frontend** | React 19, Vite 8, Tailwind CSS v4 (`@tailwindcss/vite`), Recharts 3, Lucide React, Google Fonts (`Pixelify Sans`, `VT323`, `Silkscreen`, `Share Tech Mono`) |
| **Backend** | Python 3, stdlib `http.server`, `socket`, `select`, `threading`, `urllib`, `numpy`, `pandas`, `joblib` |
| **ML & Data** | `scikit-learn` (`RandomForestClassifier`, `DecisionTreeClassifier`, `LinearSVC`, `LogisticRegression`, `StandardScaler`, `Pipeline`) |
| **Traffic Tools** | Python (`scripts/external_packet_sender.py`), C# .NET (`tools/Packet_Injector.cs`) |
| **Linting / Build** | `oxlint`, Vite bundler, root npm scripts |

---

## UI Theme & Color Palette

CampusGuard 98 uses an **authentic Windows 95/98 Desktop OS** aesthetic inspired by classic SOC workstations and Minesweeper LED displays.

| Role | Color | Hex |
| :--- | :--- | :--- |
| Desktop Teal | Classic Win95 Teal | `#008080` |
| Window / Chrome Surface | Silver Gray | `#C0C0C0` |
| Bevel Highlight | Pure White | `#FFFFFF` |
| Inner Highlight | Light Silver | `#DFDFDF` |
| Bevel Shadow | Dark Gray | `#808080` |
| Deep Shadow / Text | Pure Black | `#000000` |
| Active Title Bar | Navy → Azure Gradient | `#000080` → `#1084D0` |
| Inactive Title Bar | Gray Gradient | `#808080` → `#B5B5B5` |
| Dark Terminal Console | Phosphor Green on Black | `#00FF66` on `#000000` |
| Minesweeper LED Counter | Glowing Red on Black | `#FF0000` on `#000000` |

**Attack Class Semantic Colors:**

| Class | Color | Hex |
| :--- | :--- | :--- |
| Benign | Emerald | `#10B981` |
| DDoS | Red | `#EF4444` |
| DoS | Orange | `#F97316` |
| Spoofing | Yellow | `#EAB308` |
| Brute Force | Purple | `#A855F7` |

**Switchable Desktop Wallpapers:** `Bliss Grass & Sky`, `Windows 95 Teal (#008080)`, `Windows 98 Navy (#000080)`, and `SOC Cyber Grid (#001108)`.

---

## Dashboard Applications (10 Programs)

All modules are launched from the top **Program Explorer** (`C:\CAMPUS_GUARD\PROGRAMS`) or the bottom **Start** menu taskbar:

| Program | Description |
| :--- | :--- |
| `Dashboard.exe` | High-level SOC security overview, live KPIs, and threat summaries |
| `Live_Network.exe` | Real-time packet sniffer control, adapter picker, and live probe launcher |
| `Traffic_Analysis.exe` | Flow volume, protocol breakdowns, and packet/byte distribution charts |
| `Threat_Detection.exe` | Active incident queue with severity filters and alert details |
| `ML_Models.dll` | Architecture specs, deployment tiers, pros/cons for all trained models |
| `Performance.xls` | Empirical accuracy, precision, recall, F1, latency, and throughput comparisons |
| `Confusion_Matrix.sys` | Interactive 2×2 binary and 5×5 multiclass confusion matrices |
| `Dataset_Explorer.db` | CIC IoT-DIAD 2024 splits, verified classes, and 63-feature/20-excluded audit |
| `Prediction_Lab.exe` | Single-flow and CSV inference testing with selectable model & task mode |
| `Settings.cpl` | Wallpaper themes, default model, task mode, telemetry interval, API host config |

**Bonus Retro Components:** `MinesweeperModal.jsx` (playable Minesweeper easter egg), `VirusAlertModal.jsx` (classic Win95 threat alert dialog), `RetroIcon.jsx`, `StatusBadge.jsx`, and `Win95Button.jsx`.

---

## Dataset & Feature Engineering

- **Source Dataset:** `CIC IoT-DIAD 2024`
- **Total Audited Flows:** `13,161,473`
- **Cleaned & Filtered Flows:** `626,678`
- **Stratified Splits:**
  - **Train (70%):** `438,674` flows
  - **Validation (15%):** `94,002` flows
  - **Test (15%, Held-Out):** `94,002` flows
- **Model Features:** `63` numerical flow metrics (bidirectional packet counts, lengths, throughput, IAT stats, TCP flags, window sizes, header lengths, active/idle windows).
- **Excluded Features (`20`):**
  - *Identifiers (6):* `Flow ID`, `Src IP`, `Src Port`, `Dst IP`, `Dst Port`, `Timestamp`
  - *Zero-Variance Constants (7):* `Bwd PSH Flags`, `Fwd URG Flags`, `Bwd URG Flags`, `URG Flag Count`, `Fwd Bytes/Bulk Avg`, `Fwd Packet/Bulk Avg`, `Fwd Bulk Rate Avg`
  - *Collinear / Redundant (7):* `Fwd Segment Size Avg`, `Bwd Segment Size Avg`, `Subflow Fwd Packets`, `Subflow Fwd Bytes`, `Subflow Bwd Packets`, `Subflow Bwd Bytes`, `Average Packet Size`

**Verified Classes (5):**

| ID | Class | Train Flows | Test Flows | Train Share |
| :---: | :--- | ---: | ---: | ---: |
| 0 | Benign | 278,797 | 59,743 | 63.55% |
| 1 | DDoS | 52,500 | 11,250 | 11.97% |
| 2 | DoS | 52,500 | 11,250 | 11.97% |
| 3 | Spoofing | 52,344 | 11,216 | 11.93% |
| 4 | Brute Force | 2,533 | 543 | 0.58% |

> **Excluded Unverified Classes:** `Mirai`, `Web-based`, and `Recon` were isolated/excluded due to missing or unverified labels in cleaned slices.

---

## ML Models & Benchmark Results

All evaluations are measured on the held-out **94,002-flow test set** (`frontend/src/data/projectMetrics.js`).

### Binary Classification (Benign vs Attack)

| Model | Accuracy | Precision | Recall | Specificity | FPR | Macro F1 | Latency (µs) | Throughput (flows/s) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Random Forest (Optimized)** | **93.74%** | **97.32%** | **85.17%** | **98.66%** | **1.344%** | **0.9305** | 8.10 | 123,456 |
| **Decision Tree (Optimized)** | 92.60% | 96.56% | 82.64% | 98.57% | 1.432% | 0.9173 | **0.28** | **3,570,000** |
| **Linear SVM** | 85.33% | 87.69% | 69.50% | 94.40% | 5.597% | 0.8332 | 0.49 | 2,036,397 |
| **Logistic Regression** | 85.04% | 86.46% | 69.88% | 93.73% | 6.274% | 0.8307 | 0.47 | 2,106,058 |

### Multiclass Classification (5 Verified Classes)

| Model | Accuracy | Macro F1 | Weighted F1 | Macro Prec. | Macro Rec. | Latency (µs) | Throughput (flows/s) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Random Forest (Optimized)** | **91.01%** | **0.7873** | **0.9109** | **77.72%** | **79.96%** | 3.45 | 289,855 |
| **Linear SVM (OvR)** | 83.03% | 0.5787 | 0.8002 | 59.79% | 59.06% | **0.622** | **1,608,214** |
| **Logistic Regression** | 51.46% | 0.5452 | 0.5983 | 60.12% | 70.18% | 0.706 | 1,416,022 |

> **Note:** Earlier unoptimized multiclass Random Forest metrics are also recorded in [`models/multiclass/multiclass_config.json`](./models/multiclass/multiclass_config.json) (84.69% accuracy, 0.7230 macro F1). The table above reflects the latest retrained/optimized models reflected in the SOC dashboard.

---

## Backend REST API & Live Capture

`backend/live_server.py` binds to `0.0.0.0:8000` (HTTP REST & inbound honeypot) and opens a raw TCP honeypot socket on port `8888`.

| Method | Endpoint | Purpose |
| :---: | :--- | :--- |
| `GET` | `/api/health` | Service status, loaded models, active IP, counters, and inbound URLs |
| `GET` | `/api/network/interfaces` | Enumerate available network adapters and primary active IP |
| `GET` | `/api/network/status` | Current capture state, interface, flow/packet/alert counters |
| `GET` | `/api/network/flows` | Retrieve up to 50 most recent captured and ML-scored flows |
| `GET` | `/api/models/confusion` | Ground-truth binary & multiclass confusion matrices and metrics |
| `POST` | `/api/network/start` | Start background socket monitor (`{ "interface": "all" }`) |
| `POST` | `/api/network/stop` | Stop background socket monitor |
| `POST` | `/api/network/probe` | Execute live probe (`http`, `port_scan`, `dns_flood`, `slowloris`) |
| `POST` | `/api/network/clear` | Clear captured flow buffer |
| `POST` | `/api/predict/single` | Score a single 63-feature JSON record with chosen model & task |
| `GET/POST` | `/ping`, `/attack`, `/test`, `/check`, `/` | Inbound packet interception & live ML scoring endpoints |

---

## Traffic Generators & Packet Injector Tools

Test real cross-device detection from any laptop or machine on the same Wi-Fi/hotspot:

1. **C# Windows Console App:** [`tools/Packet_Injector.cs`](./tools/Packet_Injector.cs)
   - Menu-driven injector supporting Benign Web Visit, Rapid 30-Packet DDoS Flood, TCP ACK Fragmentation Flood, HTTP Admin Credential Spraying (Brute Force), Slowloris DoS, Raw TCP Socket Recon (port `8888`), and a Full Multi-Vector Demo.
2. **Python Cross-Platform Script:** [`scripts/external_packet_sender.py`](./scripts/external_packet_sender.py)
   - Sends live HTTP/raw TCP packets from any OS to the host running `live_server.py`.

---

## Repository Structure

```text
Lightweight-ML-based-intrusion-detection-for-campus-networks/
├── backend/
│   └── live_server.py                 # Pure-stdlib HTTP REST API + live sniffer + TCP:8888 honeypot
├── frontend/
│   ├── index.html                     # Entry HTML with Google Fonts (Pixelify Sans, VT323, Silkscreen)
│   ├── vite.config.js                 # Vite 8 + React + Tailwind v4 config
│   ├── package.json                   # Frontend dependencies & scripts
│   └── src/
│       ├── index.css                  # Complete Win95/98 GUI engine, colors, cursors, wallpapers
│       ├── App.jsx                    # OS desktop shell, page router, wallpaper switcher
│       ├── context/AppContext.jsx     # Global state, backend health checks, live telemetry loop
│       ├── data/
│       │   ├── projectMetrics.js      # Ground-truth benchmarks, matrices, feature & class manifests
│       │   └── sampleFlows.js         # Verified flow presets & sample incidents
│       ├── components/
│       │   ├── layout/                # Header.jsx, Sidebar.jsx (Program Explorer), Taskbar.jsx
│       │   └── common/                # RetroIcon, Win95Button, StatusBadge, MinesweeperModal, VirusAlertModal
│       └── pages/                     # All 10 CampusGuard 98 SOC applications
├── models/
│   ├── binary/                        # Binary joblib pipelines (DT, SVM, LR, RF)
│   ├── multiclass/                    # Multiclass joblib pipelines + multiclass_config.json
│   └── full/                          # Production retrained models loaded by live_server.py
├── predictions/                       # Saved prediction CSVs (RF, SVM, raw traffic)
├── scripts/                           # Cleaning, splitting, training, inference & sniffing scripts
├── tools/
│   └── Packet_Injector.cs             # C# live packet & threat generator
├── run_all.bat                        # Windows one-click launcher (backend + frontend)
├── run_backend.bat                    # Windows backend launcher
├── run_frontend.bat                   # Windows frontend launcher
├── package.json                       # Root workspace scripts (dev, build, preview)
└── README.md                          # Project overview (this file)
```

---

## Getting Started

### Prerequisites

- **Python 3.9+** with `numpy`, `pandas`, `scikit-learn`, `joblib`
- **Node.js 18+** and `npm`

### 1. Clone the Repository

```bash
git clone https://github.com/nidhishtripathi/Lightweight-ML-based-intrusion-detection-for-campus-networks.git
cd Lightweight-ML-based-intrusion-detection-for-campus-networks
```

### 2. Run on Windows (One-Click)

Double-click or run:

```bat
run_all.bat
```

Or launch individually with `run_backend.bat` and `run_frontend.bat`.

### 3. Run Manually (macOS / Linux / Windows)

**Start the Live ML Backend:**

```bash
python3 backend/live_server.py 8000
```

- Local REST API: `http://127.0.0.1:8000`
- Raw TCP Honeypot: `<host-ip>:8888`

**Start the React Frontend (new terminal):**

```bash
cd frontend
npm install
npm run dev
```

Or from the repo root (after installing `frontend/node_modules`):

```bash
npm run dev
```

- Dashboard URL: `http://localhost:5173`

> **Offline Mode:** If the backend is not running, the frontend automatically switches to `LOCAL DISK` mode and simulates live telemetry using authentic held-out test records from `CIC IoT-DIAD 2024`.

### Build for Production

```bash
npm run build
npm run preview
```

---

## Training & Reproducibility Scripts

| Script | Purpose |
| :--- | :--- |
| `scripts/clean_dataset.py` | Chunk-wise cleaning of raw `CIC IoT-DIAD 2024` CSVs, identifier removal, label validation |
| `scripts/feature_pipeline.py` | Reusable `LightweightFeaturePipeline` and chunked batch streaming |
| `scripts/prepare_binary_splits.py` | Stratified 70/15/15 train/val/test splitting with zero-leakage isolation |
| `scripts/train_binary.py` | Binary training pipeline |
| `scripts/train_logistic_regression.py` | Balanced L2 Logistic Regression binary pipeline |
| `scripts/train_linear_svm.py` | Balanced `LinearSVC` binary pipeline with convergence & memory tracking |
| `scripts/train_random_forest.py` | Memory-controlled Random Forest binary pipeline |
| `scripts/train_multiclass.py` | 5-class multiclass training pipeline (`Benign`, `DDoS`, `DoS`, `Spoofing`, `Brute Force`) |
| `scripts/train_full.py` | Full-dataset pipeline training into `models/full/` |
| `scripts/retrain_all_optimized.py` | Retrains optimized binary & multiclass models |
| `scripts/predict_traffic.py` | CLI batch/real-time CSV inference & latency benchmarking |
| `scripts/live_packet_sniffer.py` | Standalone CLI live packet sniffer & ML classifier |
| `scripts/test_live_capture.py` | Live capture verification script |
| `scripts/external_packet_sender.py` | Cross-device live packet generator for Wi-Fi/LAN demos |
