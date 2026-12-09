# Dual Approach Intrusion Detection System

A comprehensive intrusion detection system combining signature-based and anomaly-based detection methods.

## Project Structure

```
Dual_Approach_Intrusion_Detection/
├── dataset/                    # Training and test datasets
│   ├── KDDTrain+.arff
│   ├── KDDTest+.arff
│   └── KDDTest-21.arff        # Optional zero-day testing
│
├── preprocessing/             # Data loading and preprocessing
│   ├── __init__.py
│   ├── load_data.py           # Load ARFF files
│   ├── clean_data.py          # Decoding and labeling
│   └── encode_features.py     # Categorical encoding
│
├── signature_module/          # Rule-based detection
│   ├── __init__.py
│   ├── rules.py               # Signature rules definition
│   └── signature_detector.py  # Rule-based detection logic
│
├── anomaly_module/            # ML-based anomaly detection
│   ├── __init__.py
│   ├── train_model.py         # Model training
│   ├── anomaly_detector.py    # Prediction logic
│   └── model.pkl              # Saved trained model
│
├── decision_engine/           # Decision fusion
│   ├── __init__.py
│   └── decision_logic.py      # Combine detection results
│
├── evaluation/                # Performance evaluation
│   ├── __init__.py
│   ├── metrics.py             # Accuracy, FPR, DR metrics
│   └── compare_models.py      # Comparison and visualization
│
├── logs/                      # System logs and alerts
│   └── alerts.log             # Intrusion alerts
│
├── utils/                     # Utility functions
│   └── helpers.py             # Helper functions
│
├── main.py                    # Project entry point
├── requirements.txt           # Python dependencies
└── README.md                  # This file
```

## Features

- **Signature-Based Detection**: Rule-based detection of known attack patterns
- **Anomaly Detection**: Machine learning models to identify unusual network behavior
- **Decision Engine**: Combines both approaches for robust detection
- **Performance Metrics**: Comprehensive evaluation metrics
- **Logging System**: Alert tracking and logging

## Installation

1. Install dependencies:
```bash
pip install -r requirements.txt
```

2. Prepare datasets:
   - Place KDD Cup datasets in `dataset/` directory
   - Datasets should be in ARFF format

## Usage

```bash
python main.py
```

## Components

### Preprocessing Module
- Loads ARFF format datasets
- Cleans and normalizes data
- Encodes categorical features

### Signature Module
- Defines attack signatures and rules
- Performs pattern matching detection
- Tracks triggered rules

### Anomaly Module
- Trains ML models (Isolation Forest, One-Class SVM)
- Detects statistical anomalies
- Provides anomaly scores

### Decision Engine
- Combines signature and anomaly results
- Weighted decision making
- Configurable thresholds

### Evaluation Module
- Calculates performance metrics
- Compares multiple models
- Generates comparison tables

## Metrics

- **Accuracy**: Overall correctness
- **Precision**: False positive control
- **Recall/Detection Rate**: Attack detection capability
- **F1-Score**: Harmonic mean of precision and recall
- **False Positive Rate**: Type I error rate
- **ROC-AUC**: Area under ROC curve

## Configuration

Adjust weights and thresholds in `decision_engine/decision_logic.py`:

```python
decision_engine = DecisionEngine(
    signature_weight=0.5,
    anomaly_weight=0.5
)
```

## License

All rights reserved.

## Authors

Intrusion Detection System Development Team
