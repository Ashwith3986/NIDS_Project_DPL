# NIDS_Project_DPL — Deep Defender

**Deep Defender** is a Deep Learning–based Network Intrusion Detection System (NIDS) powered by a **6-model Weighted Bagging Ensemble** (3 ANN + 2 CNN + 1 CNN→ANN Pipeline) trained on **CICIDS2018** flow features (`77` features). It provides real-time intrusion detection, alerting, simulated IP blocking, a live web dashboard, and a PyQt5 desktop application.

---

## Key Features

- **6-Model Weighted Bagging Ensemble (`models.py`, `train.py`, `detect.py`)**
  - `3` Artificial Neural Networks (`ann_bag_0.h5` – `ann_bag_2.h5`)
  - `2` 1D Convolutional Neural Networks (`cnn_bag_0.h5` – `cnn_bag_1.h5`)
  - `1` Combined CNN→ANN Pipeline (`pipeline_model.h5`)
  - Anti-dilution confidence aggregation + weighted ensemble (`0.25 ANN + 0.25 CNN + 0.50 Pipeline`) with `StandardScaler` (`scaler.pkl`).
- **Dataset Replay Detection Engine (`detect.py`)**
  - Streams stratified normal and attack flows from local CICIDS2018 CSV datasets (`deep_defender_training_data.csv`, falling back to `02-15-2018.csv`, `02-22-2018.csv`, `02-20-2018.csv`).
  - Evaluates flows in real time across `Benign`, `DDoS attacks-LOIC-HTTP`, `DoS attacks-GoldenEye`, `DoS attacks-Slowloris`, `Brute Force -Web`, and `Brute Force -XSS`.
  - Automatically flags alerts (`THRESHOLD = 0.50`), logs to `alerts.log` / `blocked_ips.log`, tracks simulated firewall blocks (`BLOCK_THRESHOLD = 0.75`), and counts subsequent packets from blocked IPs as dropped.
- **Live Web Dashboard (`dashboard.py`)**
  - Runs an interactive dashboard on `http://localhost:8080` featuring live packet rate curves (Normal vs. Attack), detection rate gauge, attack-type doughnut breakdown, recent alerts with CSV export, and blocked IP management.
- **PyQt5 Desktop GUI (`ui.py`)**
  - Dark-themed desktop interface with non-blocking model loading, live packet feed, filterable Alerts tab (`All` / `ATTACK` / `BLOCKED`) with CSV export, Blocked IPs tab with manual block/unblock controls, Model Info, configurable Settings (alert threshold, auto-block threshold, blocking toggle), and system tray minimize/quit support.
- **CICIDS2018 Feature Extractor (`features.py`)**
  - `FlowTracker` and `extract_flow_features()` aligned to the exact 77-feature `feature_names.pkl` schema (microsecond IAT/duration, binary TCP flags, transport payload lengths, bidirectional headers, and TCP initial windows).

---

## Project Structure

```text
nids_project/
├── main.py              # CLI runner for the detection engine
├── detect.py            # Ensemble loader, dataset replay engine, alerting & blocking
├── dashboard.py         # HTTP server (localhost:8080) and live web dashboard
├── ui.py                # PyQt5 desktop application
├── shared.py            # Thread-safe stats, packet queue, stop event & dataset source helpers
├── features.py          # 77-feature CICIDS2018 flow feature extractor
├── models.py            # Keras model builders (ANN, CNN, CNN->ANN Pipeline)
├── build_dataset.py     # Samples and aligns raw CICIDS2018 CSV files
├── train.py             # Trains the bagging ensemble, saves .h5/.pkl artifacts & plots/
├── DEMO_RESET.bat       # Windows helper to stop Python processes & reset firewall rules
├── plots/               # Training histories, confusion matrices, ROC curves & bag variance
├── ann_bag_0..2.h5      # Trained ANN bag models
├── cnn_bag_0..1.h5      # Trained CNN bag models
├── pipeline_model.h5    # Trained CNN->ANN pipeline model
└── *.pkl                # scaler.pkl, input_dim.pkl, feature_names.pkl, n_*_bags.pkl
```

---

## Requirements & Setup

- **Python:** `3.10` (configured in the `nids_gpu` Conda environment)
- **Libraries:** `tensorflow-cpu` (2.10) + `tensorflow-directml-plugin` (or standard TensorFlow), `PyQt5`, `scapy`, `scikit-learn`, `pandas`, `numpy`, `joblib`, `matplotlib`, `seaborn`
- **Dataset:** Place CICIDS2018 CSV files (`02-15-2018.csv`, `02-20-2018.csv`, `02-22-2018.csv`) or the sampled `deep_defender_training_data.csv` in the repository root (`*.csv` files are git-ignored due to size).

---

## Usage

### 1. Run the Web Dashboard + Detection Engine
```powershell
python -u dashboard.py
```
Then open `http://localhost:8080` in your browser.

### 2. Run the PyQt5 Desktop Application
```powershell
python ui.py
```
Click **Start Deep Defender** to start dataset replay and launch the companion dashboard (`http://localhost:8080`).

### 3. Run the CLI Engine Only
```powershell
python main.py
```

### 4. Rebuild Dataset & Retrain Models (Optional)
```powershell
python build_dataset.py
python train.py
```
