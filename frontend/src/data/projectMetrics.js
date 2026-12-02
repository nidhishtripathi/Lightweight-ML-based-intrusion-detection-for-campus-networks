// projectMetrics.js – Ground Truth Metrics & Benchmark Data (Retrained & Optimized)
// Source: reports/model_training/full_report.md & multiclass_classification_report.md
// Dataset: CIC IoT-DIAD 2024 Held-Out Test Set (94,002 flows)

export const DATASET_INFO = {
  name: "CIC IoT-DIAD 2024",
  totalAuditedFlows: 13161473,
  cleanedFilteredFlows: 626678,
  splits: {
    train: { count: 438674, percentage: 70 },
    val: { count: 94002, percentage: 15 },
    test: { count: 94002, percentage: 15 }
  },
  featureCount: 63,
  excludedFeaturesCount: 20,
  verifiedClasses: [
    { id: 0, name: "Benign", trainCount: 278797, testCount: 59743, trainPercent: 63.55, color: "#10b981", badge: "emerald" },
    { id: 1, name: "DDoS", trainCount: 52500, testCount: 11250, trainPercent: 11.97, color: "#ef4444", badge: "red" },
    { id: 2, name: "DoS", trainCount: 52500, testCount: 11250, trainPercent: 11.97, color: "#f97316", badge: "orange" },
    { id: 3, name: "Spoofing", trainCount: 52344, testCount: 11216, trainPercent: 11.93, color: "#eab308", badge: "yellow" },
    { id: 4, name: "Brute Force", trainCount: 2533, testCount: 543, trainPercent: 0.58, color: "#a855f7", badge: "purple" }
  ],
  excludedUnverifiedClasses: [
    { name: "Mirai", reason: "Zero verified capture records in cleaned slices; isolated to eliminate label ambiguity" },
    { name: "Web-based", reason: "Unverified capture prefix in raw dataset; excluded for zero-leakage safety" },
    { name: "Recon", reason: "Headerless/quarantine captures in raw repository; excluded from verified ground truth" }
  ]
};

export const BINARY_BENCHMARKS = [
  {
    id: "random_forest",
    name: "Random Forest (Optimized)",
    subtitle: "100 Trees, Max Depth 24, Min Samples Split 4",
    tier: "Core SOC Deep Inspection",
    accuracy: 93.74,
    precision: 97.32,
    recall: 85.17,
    specificity: 98.66,
    fpr: 1.344,
    fnr: 14.825,
    macroF1: 0.9305,
    latencyUs: 8.10,
    throughput: 123456,
    modelSizeMb: 32.05,
    trainingTimeSec: 64.37,
    confusionMatrix: {
      tn: 58940,
      fp: 803,
      fn: 5079,
      tp: 29180,
      total: 94002
    },
    pros: [
      "Highest overall accuracy (93.74%) & precision (97.32%)",
      "Lowest False Positive Rate (1.344% – only 803 false alarms)",
      "High attack detection recall (85.17% – 29,180 attacks detected)"
    ],
    cons: ["Slightly higher RAM footprint (32 MB) due to deeper trees", "8.10 µs inference latency"],
    recommendedLocation: "Central Campus SOC Inspection Cluster"
  },
  {
    id: "decision_tree",
    name: "Decision Tree (Optimized)",
    subtitle: "Depth 22, Min Samples Leaf 2",
    tier: "Wire-Rate Edge Pre-Filter",
    accuracy: 92.60,
    precision: 96.56,
    recall: 82.64,
    specificity: 98.57,
    fpr: 1.432,
    fnr: 17.360,
    macroF1: 0.9173,
    latencyUs: 0.28,
    throughput: 3570000,
    modelSizeMb: 0.25,
    trainingTimeSec: 20.83,
    confusionMatrix: {
      tn: 58887,
      fp: 856,
      fn: 5946,
      tp: 28313,
      total: 94002
    },
    pros: [
      "Ultra-low latency (0.28 µs) enables wire-rate line speed filtering",
      "Remarkable accuracy (92.60%) rivaling ensemble models",
      "Compact 0.25 MB footprint suitable for boundary switches & SmartNICs"
    ],
    cons: ["Lower attack recall than Random Forest on stealthy attacks", "Higher sensitivity to single-feature boundary shifts"],
    recommendedLocation: "Boundary Routers & SmartNICs (Hardware pre-filter)"
  },
  {
    id: "linear_svm",
    name: "Linear SVM",
    subtitle: "LinearSVC with StandardScaler",
    tier: "Low-Power Gateway Tier",
    accuracy: 85.33,
    precision: 87.69,
    recall: 69.50,
    specificity: 94.40,
    fpr: 5.597,
    fnr: 30.50,
    macroF1: 0.8332,
    latencyUs: 0.49,
    throughput: 2036397,
    modelSizeMb: 0.005,
    trainingTimeSec: 52.93,
    confusionMatrix: {
      tn: 56399,
      fp: 3344,
      fn: 10449,
      tp: 23810,
      total: 94002
    },
    pros: ["Sub-microsecond latency (0.49 µs)", "Ultra-compact (< 5 KB) parameter weights", "Robust maximum-margin boundary"],
    cons: ["Misses non-linear attack signatures (30.5% FNR)", "Requires strict feature standard scaling"],
    recommendedLocation: "IoT Edge Gateways & Subnet Bridges"
  },
  {
    id: "logistic_regression",
    name: "Logistic Regression",
    subtitle: "L2 Regularized LBFGS with StandardScaler",
    tier: "Fast Linear Baseline",
    accuracy: 85.04,
    precision: 86.46,
    recall: 69.88,
    specificity: 93.73,
    fpr: 6.274,
    fnr: 30.12,
    macroF1: 0.8307,
    latencyUs: 0.47,
    throughput: 2106058,
    modelSizeMb: 0.005,
    trainingTimeSec: 9.97,
    confusionMatrix: {
      tn: 55995,
      fp: 3748,
      fn: 10318,
      tp: 23941,
      total: 94002
    },
    pros: ["Sub-microsecond latency (0.47 µs)", "Native well-calibrated posterior probabilities", "Fastest training time (9.97 s)"],
    cons: ["Limited by linear hyperplanes", "6.27% False Positive Rate"],
    recommendedLocation: "Embedded Micro-Sensors & Lightweight Monitors"
  }
];

export const MULTICLASS_BENCHMARKS = [
  {
    id: "random_forest_multiclass",
    name: "Random Forest (Multiclass - Optimized)",
    subtitle: "100 Trees, Max Depth 25 (5 Verified Classes)",
    accuracy: 91.01,
    macroF1: 0.7873,
    weightedF1: 0.9109,
    macroPrecision: 77.72,
    macroRecall: 79.96,
    latencyUs: 3.45,
    throughput: 289855,
    trainingTimeSec: 53.00,
    modelSizeMb: 35.20,
    perClass: [
      { name: "Benign", support: 59743, precision: 93.84, recall: 92.78, f1: 0.9331, specificity: 90.02, fpr: 9.98 },
      { name: "DDoS", support: 11250, precision: 99.62, recall: 98.43, f1: 0.9902, specificity: 99.78, fpr: 0.22 },
      { name: "DoS", support: 11250, precision: 95.65, recall: 98.47, f1: 0.9704, specificity: 99.39, fpr: 0.61 },
      { name: "Spoofing", support: 11216, precision: 67.30, recall: 69.06, f1: 0.6817, specificity: 95.42, fpr: 4.58 },
      { name: "Brute Force", support: 543, precision: 32.46, recall: 41.07, f1: 0.3629, specificity: 99.50, fpr: 0.50 }
    ],
    // 5x5 Matrix: Row = Actual, Col = Predicted [Benign, DDoS, DoS, Spoofing, Brute Force]
    matrix: [
      [55429, 15, 355, 3593, 351],  // Benign
      [72, 11073, 60, 45, 0],       // DDoS
      [96, 19, 11078, 56, 1],       // DoS
      [3261, 8, 89, 7746, 112],     // Spoofing
      [206, 0, 0, 114, 223]         // Brute Force
    ]
  },
  {
    id: "linear_svm_multiclass",
    name: "Linear SVM (Multiclass)",
    subtitle: "LinearSVC OvR with StandardScaler",
    accuracy: 83.03,
    macroF1: 0.5787,
    weightedF1: 0.8002,
    macroPrecision: 59.79,
    macroRecall: 59.06,
    latencyUs: 0.622,
    throughput: 1608214,
    trainingTimeSec: 259.55,
    modelSizeMb: 0.01,
    perClass: [
      { name: "Benign", support: 59743, precision: 84.71, recall: 93.23, f1: 0.8876, specificity: 70.64, fpr: 29.356 },
      { name: "DDoS", support: 11250, precision: 94.22, recall: 97.62, f1: 0.9589, specificity: 99.19, fpr: 0.814 },
      { name: "DoS", support: 11250, precision: 79.42, recall: 90.07, f1: 0.8441, specificity: 96.83, fpr: 3.173 },
      { name: "Spoofing", support: 11216, precision: 37.10, recall: 10.87, f1: 0.1681, specificity: 97.50, fpr: 2.497 },
      { name: "Brute Force", support: 543, precision: 3.49, recall: 3.50, f1: 0.0350, specificity: 99.44, fpr: 0.562 }
    ],
    matrix: [
      [55700, 39, 1796, 1917, 291],
      [118, 10982, 120, 27, 3],
      [393, 609, 10133, 111, 4],
      [9034, 26, 710, 1219, 227],
      [512, 0, 0, 12, 19]
    ]
  },
  {
    id: "logistic_regression_multiclass",
    name: "Logistic Regression (Multiclass)",
    subtitle: "Multinomial Logistic Regression with StandardScaler",
    accuracy: 51.46,
    macroF1: 0.5452,
    weightedF1: 0.5983,
    macroPrecision: 60.12,
    macroRecall: 70.18,
    latencyUs: 0.706,
    throughput: 1416022,
    trainingTimeSec: 66.70,
    modelSizeMb: 0.01,
    perClass: [
      { name: "Benign", support: 59743, precision: 89.80, recall: 38.02, f1: 0.5342, specificity: 92.47, fpr: 7.531 },
      { name: "DDoS", support: 11250, precision: 96.54, recall: 97.80, f1: 0.9717, specificity: 99.52, fpr: 0.476 },
      { name: "DoS", support: 11250, precision: 81.97, recall: 92.11, f1: 0.8674, specificity: 97.25, fpr: 2.754 },
      { name: "Spoofing", support: 11216, precision: 30.78, recall: 34.02, f1: 0.3232, specificity: 89.63, fpr: 10.368 },
      { name: "Brute Force", support: 543, precision: 1.50, recall: 88.95, f1: 0.0294, specificity: 65.99, fpr: 34.015 }
    ],
    matrix: [
      [22713, 55, 1717, 8177, 27081],
      [53, 11002, 99, 80, 16],
      [242, 308, 10362, 305, 33],
      [2246, 31, 463, 3816, 4660],
      [39, 0, 0, 21, 483]
    ]
  }
];

export const FLOW_FEATURES_LIST = [
  { name: "Protocol", group: "Network Header", type: "Integer", desc: "Transport Layer Protocol (6 = TCP, 17 = UDP, 1 = ICMP)" },
  { name: "Flow Duration", group: "Flow Timing", type: "Integer", desc: "Total microsecond duration of the bidirectional flow" },
  { name: "Total Fwd Packet", group: "Flow Volume", type: "Integer", desc: "Total packets transmitted in forward direction" },
  { name: "Total Bwd packets", group: "Flow Volume", type: "Integer", desc: "Total packets transmitted in backward direction" },
  { name: "Total Length of Fwd Packet", group: "Packet Length", type: "Float", desc: "Aggregate bytes sent in forward payload" },
  { name: "Total Length of Bwd Packet", group: "Packet Length", type: "Float", desc: "Aggregate bytes sent in backward payload" },
  { name: "Fwd Packet Length Max", group: "Packet Length", type: "Float", desc: "Maximum length of forward packet" },
  { name: "Fwd Packet Length Min", group: "Packet Length", type: "Float", desc: "Minimum length of forward packet" },
  { name: "Fwd Packet Length Mean", group: "Packet Length", type: "Float", desc: "Mean length of forward packets" },
  { name: "Fwd Packet Length Std", group: "Packet Length", type: "Float", desc: "Standard deviation of forward packet lengths" },
  { name: "Bwd Packet Length Max", group: "Packet Length", type: "Float", desc: "Maximum length of backward packet" },
  { name: "Bwd Packet Length Min", group: "Packet Length", type: "Float", desc: "Minimum length of backward packet" },
  { name: "Bwd Packet Length Mean", group: "Packet Length", type: "Float", desc: "Mean length of backward packets" },
  { name: "Bwd Packet Length Std", group: "Packet Length", type: "Float", desc: "Standard deviation of backward packet lengths" },
  { name: "Flow Bytes/s", group: "Throughput", type: "Float", desc: "Flow byte transfer rate per second" },
  { name: "Flow Packets/s", group: "Throughput", type: "Float", desc: "Flow packet transfer rate per second" },
  { name: "Flow IAT Mean", group: "Inter-Arrival Time", type: "Float", desc: "Mean time between consecutive flow packets" },
  { name: "Flow IAT Std", group: "Inter-Arrival Time", type: "Float", desc: "Standard deviation of packet inter-arrival times" },
  { name: "Flow IAT Max", group: "Inter-Arrival Time", type: "Float", desc: "Maximum time gap between packets in flow" },
  { name: "Flow IAT Min", group: "Inter-Arrival Time", type: "Float", desc: "Minimum time gap between packets in flow" },
  { name: "Fwd IAT Total", group: "Inter-Arrival Time", type: "Float", desc: "Total time between packets in forward direction" },
  { name: "Fwd IAT Mean", group: "Inter-Arrival Time", type: "Float", desc: "Mean inter-arrival time in forward direction" },
  { name: "Fwd IAT Std", group: "Inter-Arrival Time", type: "Float", desc: "Standard deviation of forward inter-arrival time" },
  { name: "Fwd IAT Max", group: "Inter-Arrival Time", type: "Float", desc: "Max inter-arrival time in forward direction" },
  { name: "Fwd IAT Min", group: "Inter-Arrival Time", type: "Float", desc: "Min inter-arrival time in forward direction" },
  { name: "Bwd IAT Total", group: "Inter-Arrival Time", type: "Float", desc: "Total time between packets in backward direction" },
  { name: "Bwd IAT Mean", group: "Inter-Arrival Time", type: "Float", desc: "Mean inter-arrival time in backward direction" },
  { name: "Bwd IAT Std", group: "Inter-Arrival Time", type: "Float", desc: "Standard deviation of backward inter-arrival time" },
  { name: "Bwd IAT Max", group: "Inter-Arrival Time", type: "Float", desc: "Max inter-arrival time in backward direction" },
  { name: "Bwd IAT Min", group: "Inter-Arrival Time", type: "Float", desc: "Min inter-arrival time in backward direction" },
  { name: "Fwd PSH Flags", group: "TCP Flags", type: "Integer", desc: "Number of PUSH flags in forward direction" },
  { name: "Fwd Header Length", group: "Header Size", type: "Integer", desc: "Total forward header bytes" },
  { name: "Bwd Header Length", group: "Header Size", type: "Integer", desc: "Total backward header bytes" },
  { name: "Fwd Packets/s", group: "Throughput", type: "Float", desc: "Forward packet transmission rate per second" },
  { name: "Bwd Packets/s", group: "Throughput", type: "Float", desc: "Backward packet transmission rate per second" },
  { name: "Packet Length Min", group: "Packet Length", type: "Float", desc: "Minimum observed packet length in entire flow" },
  { name: "Packet Length Max", group: "Packet Length", type: "Float", desc: "Maximum observed packet length in entire flow" },
  { name: "Packet Length Mean", group: "Packet Length", type: "Float", desc: "Mean packet length across both directions" },
  { name: "Packet Length Std", group: "Packet Length", type: "Float", desc: "Standard deviation of all packet lengths" },
  { name: "Packet Length Variance", group: "Packet Length", type: "Float", desc: "Variance of all packet lengths" },
  { name: "FIN Flag Count", group: "TCP Flags", type: "Integer", desc: "Total FIN flag terminations observed" },
  { name: "SYN Flag Count", group: "TCP Flags", type: "Integer", desc: "Total SYN connection requests observed" },
  { name: "RST Flag Count", group: "TCP Flags", type: "Integer", desc: "Total RST connection reset flags observed" },
  { name: "PSH Flag Count", group: "TCP Flags", type: "Integer", desc: "Total PSH flags pushing data without buffering" },
  { name: "ACK Flag Count", group: "TCP Flags", type: "Integer", desc: "Total ACK acknowledgment packets observed" },
  { name: "ECE Flag Count", group: "TCP Flags", type: "Integer", desc: "Total Explicit Congestion Notification Echo flags" },
  { name: "Down/Up Ratio", group: "Flow Dynamics", type: "Float", desc: "Ratio of download packets to upload packets" },
  { name: "Init Fwd Win Bytes", group: "TCP Window", type: "Integer", desc: "Initial TCP window byte advertisement (forward)" },
  { name: "Init Bwd Win Bytes", group: "TCP Window", type: "Integer", desc: "Initial TCP window byte advertisement (backward)" },
  { name: "Fwd Act Data Pkts", group: "Flow Volume", type: "Integer", desc: "Count of forward packets with non-zero payload" },
  { name: "Fwd Seg Size Min", group: "Header Size", type: "Integer", desc: "Minimum forward TCP segment size" },
  { name: "Active Mean", group: "Activity Window", type: "Float", desc: "Mean duration of active transmission periods" },
  { name: "Active Std", group: "Activity Window", type: "Float", desc: "Standard deviation of active transmission periods" },
  { name: "Active Max", group: "Activity Window", type: "Float", desc: "Maximum observed active transmission duration" },
  { name: "Active Min", group: "Activity Window", type: "Float", desc: "Minimum observed active transmission duration" },
  { name: "Idle Mean", group: "Activity Window", type: "Float", desc: "Mean duration of idle quiet periods" },
  { name: "Idle Std", group: "Activity Window", type: "Float", desc: "Standard deviation of idle quiet periods" },
  { name: "Idle Max", group: "Activity Window", type: "Float", desc: "Maximum observed idle quiet duration" },
  { name: "Idle Min", group: "Activity Window", type: "Float", desc: "Minimum observed idle quiet duration" }
];

export const EXCLUDED_FEATURES = [
  { name: "Flow ID", category: "Identifier", reason: "Direct identity leakage – Memorizes network session IDs" },
  { name: "Src IP", category: "Identifier", reason: "Direct identity leakage – Overfits to specific host addresses" },
  { name: "Src Port", category: "Identifier", reason: "Direct identity leakage – Overfits to testbed dynamic ports" },
  { name: "Dst IP", category: "Identifier", reason: "Direct identity leakage – Targets victim host address" },
  { name: "Dst Port", category: "Identifier", reason: "Direct identity leakage – Targets specific service ports" },
  { name: "Timestamp", category: "Identifier", reason: "Temporal leakage – Memorizes the experiment run clock" },
  { name: "Bwd PSH Flags", category: "Zero Variance", reason: "Constant 0 across 100% of captured records" },
  { name: "Fwd URG Flags", category: "Zero Variance", reason: "Constant 0 across 100% of captured records" },
  { name: "Bwd URG Flags", category: "Zero Variance", reason: "Constant 0 across 100% of captured records" },
  { name: "URG Flag Count", category: "Zero Variance", reason: "Constant 0 across 100% of captured records" },
  { name: "Fwd Bytes/Bulk Avg", category: "Zero Variance", reason: "Constant 0 across 100% of captured records" },
  { name: "Fwd Packet/Bulk Avg", category: "Zero Variance", reason: "Constant 0 across 100% of captured records" },
  { name: "Fwd Bulk Rate Avg", category: "Zero Variance", reason: "Constant 0 across 100% of captured records" },
  { name: "Fwd Segment Size Avg", category: "Redundant", reason: "Strict mathematical duplicate of Fwd Packet Length Mean" },
  { name: "Bwd Segment Size Avg", category: "Redundant", reason: "Strict mathematical duplicate of Bwd Packet Length Mean" },
  { name: "Subflow Fwd Packets", category: "Redundant", reason: "Strict mathematical duplicate of Total Fwd Packet" },
  { name: "Subflow Fwd Bytes", category: "Redundant", reason: "Strict mathematical duplicate of Total Length of Fwd Packet" },
  { name: "Subflow Bwd Packets", category: "Redundant", reason: "Strict mathematical duplicate of Total Bwd packets" },
  { name: "Subflow Bwd Bytes", category: "Redundant", reason: "Strict mathematical duplicate of Total Length of Bwd Packet" },
  { name: "Average Packet Size", category: "Redundant", reason: "Collinear duplicate of Packet Length Mean" }
];
