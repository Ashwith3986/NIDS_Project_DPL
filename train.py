import pandas as pd
import numpy as np
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix, roc_curve, auc
from sklearn.utils import resample
from models import build_ann, build_cnn, build_cnn_ann_pipeline
import joblib
import os
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import seaborn as sns
from tensorflow.keras.callbacks import EarlyStopping, ReduceLROnPlateau

# ── Universal label definitions ───────────────
LABEL_CANDIDATES = [
    'label', 'Label', 'LABEL', 'class', 'Class',
    'CLASS', 'attack', 'Attack', 'category',
    'Category', 'target', 'Target', ' Label'
]

# ── Bagging config ────────────────────────────
N_ANN_BAGS = 3   # number of ANN bag models
N_CNN_BAGS = 2   # number of CNN bag models
BAG_RATIO  = 0.8 # fraction of data per bag

def find_label_column(df):
    for candidate in LABEL_CANDIDATES:
        if candidate in df.columns:
            return candidate
    for col in df.columns:
        if col.strip().lower() in ['label', 'class', 'attack', 'category']:
            return col
    return None

def preprocess_dataframe(df, label_col):
    cat_cols = df.select_dtypes(include=['object']).columns.tolist()
    if label_col in cat_cols:
        cat_cols.remove(label_col)
    le = LabelEncoder()
    for col in cat_cols:
        try:
            df[col] = le.fit_transform(df[col].astype(str))
        except Exception:
            df = df.drop(columns=[col])
    df = df.apply(pd.to_numeric, errors='coerce')
    df.replace([np.inf, -np.inf], np.nan, inplace=True)
    df.dropna(inplace=True)
    return df

# ── Bootstrap sample for bagging ──────────────
def bootstrap_sample(X, y, ratio=0.8, random_state=42):
    """Sample with replacement — core of bagging."""
    n = int(len(X) * ratio)
    rng = np.random.RandomState(random_state)
    idx = rng.choice(len(X), size=n, replace=True)
    return X[idx], y[idx]

# ── Callbacks factory ─────────────────────────
def make_callbacks(patience=4):
    return [
        EarlyStopping(
            monitor='val_loss',
            patience=patience,
            restore_best_weights=True,
            verbose=1
        ),
        ReduceLROnPlateau(
            monitor='val_loss',
            factor=0.5,
            patience=2,
            min_lr=1e-6,
            verbose=1
        )
    ]

# ── Evaluation plots ──────────────────────────
def plot_confusion_matrix(y_true, y_pred, model_name, save_path):
    cm  = confusion_matrix(y_true, y_pred)
    fig, ax = plt.subplots(figsize=(6, 5))
    sns.heatmap(cm, annot=True, fmt='d', cmap='Blues', ax=ax,
                xticklabels=['Normal', 'Attack'],
                yticklabels=['Normal', 'Attack'])
    ax.set_title(f'{model_name} — Confusion Matrix', fontsize=13)
    ax.set_ylabel('True Label')
    ax.set_xlabel('Predicted Label')
    plt.tight_layout()
    plt.savefig(save_path, dpi=150)
    plt.close()
    print(f"  Saved: {save_path}")

def plot_roc_curves(y_test, probs_dict, save_path):
    fig, ax = plt.subplots(figsize=(8, 6))
    colors  = ['#3b82f6','#10b981','#f59e0b', '#ef4444','#8b5cf6']
    for (name, probs), color in zip(probs_dict.items(), colors):
        fpr, tpr, _ = roc_curve(y_test, probs)
        roc_auc     = auc(fpr, tpr)
        ax.plot(fpr, tpr, color=color, linewidth=2,
                label=f'{name} (AUC={roc_auc:.3f})')
    ax.plot([0,1],[0,1],'k--', linewidth=1, label='Random (AUC=0.500)')
    ax.set_xlim([-0.002, 0.05])
    ax.set_ylim([0.98, 1.002])
    ax.set_xlabel('False Positive Rate', fontsize=12)
    ax.set_ylabel('True Positive Rate', fontsize=12)
    ax.set_title('ROC Curves — Bagging Ensemble', fontsize=13)
    ax.legend(loc='lower right', fontsize=9)
    ax.grid(True, alpha=0.3)
    plt.tight_layout()
    plt.savefig(save_path, dpi=150)
    plt.close()
    print(f"  Saved: {save_path}")

def plot_training_history(history, model_name, save_path):
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12, 4))
    ax1.plot(history.history['accuracy'], label='Train', color='#3b82f6')
    ax1.plot(history.history['val_accuracy'], label='Validation', color='#10b981')
    ax1.set_title(f'{model_name} — Accuracy')
    ax1.set_xlabel('Epoch')
    ax1.set_ylabel('Accuracy')
    ax1.legend()
    ax1.grid(True, alpha=0.3)
    ax2.plot(history.history['loss'], label='Train', color='#3b82f6')
    ax2.plot(history.history['val_loss'], label='Validation', color='#10b981')
    ax2.set_title(f'{model_name} — Loss')
    ax2.set_xlabel('Epoch')
    ax2.set_ylabel('Loss')
    ax2.legend()
    ax2.grid(True, alpha=0.3)
    plt.tight_layout()
    plt.savefig(save_path, dpi=150)
    plt.close()
    print(f"  Saved: {save_path}")

def plot_bag_variance(all_probs, y_test, save_path):
    fig, axes = plt.subplots(1, 2, figsize=(12,4))
    
    stacked = np.stack(all_probs, axis=1)
    variance = np.var(stacked, axis=1)
    
    axes[0].hist(variance, bins=50, color='#3b82f6', alpha=0.7, log=True) 
    
    axes[0].set_title('Model Disagreement (Variance)', fontsize=13)
    axes[0].set_xlabel('Variance (0 = Total Agreement)', fontsize=11)
    axes[0].set_ylabel('Packet Count (Log Scale)', fontsize=11)
    axes[0].grid(True, alpha=0.3)
    
    mean_probs = np.mean(stacked, axis=1)
    fpr, tpr, _ = roc_curve(y_test, mean_probs)
    roc_auc = auc(fpr, tpr)
    
    axes[1].plot(fpr, tpr, color='#10b981', linewidth=2,
                 label=f'Bagging Ensemble (AUC={roc_auc:.4f})')
    axes[1].plot([0,1],[0,1],'k--', linewidth=1)
    
    axes[1].set_xlim([-0.001, 0.03]) 
    axes[1].set_ylim([0.97, 1.001])
    
    axes[1].set_title('Bagging Ensemble ROC (Zoomed View)', fontsize=13)
    axes[1].set_xlabel('False Positive Rate')
    axes[1].set_ylabel('True Positive Rate')
    axes[1].legend(loc='lower right')
    axes[1].grid(True, alpha=0.3)
    
    plt.tight_layout()
    plt.savefig(save_path, dpi=150)
    plt.close()
    print(f"  Saved: {save_path}")

# ═══════════════════════════════════════════════
print("=" * 55)
print("  DEEP DEFENDER — BAGGING ENSEMBLE TRAINER")
print("=" * 55)

# ── 🟢 NEW: Load Master Dataset ────────────────
dataset_file = 'deep_defender_training_data.csv'
print(f"\n[*] Loading master training dataset: {dataset_file}")

if not os.path.exists(dataset_file):
    raise FileNotFoundError(f"Could not find {dataset_file}. Please run build_dataset.py first.")

df = pd.read_csv(dataset_file, low_memory=False)
print(f"Total rows loaded: {len(df)}")

# ── 🟢 NEW: The Binarizer ──────────────────────
print("[*] Binarizing labels for binary classification...")
label_col = find_label_column(df)
if label_col is None:
    raise ValueError("Could not find a Label column in the dataset!")

# Convert 'Benign' to 0, everything else to 1
df['_label'] = df[label_col].apply(lambda x: 0 if str(x).strip() == 'Benign' else 1)
df = df.drop(columns=[label_col])

# ── 🟢 NEW: Drop Problematic Kaggle Metadata ───
# NNs need numbers, not IPs or Timestamps. 
drop_cols = ['Flow ID', 'Src IP', 'Src Port', 'Dst IP', 'Dst Port', 'Timestamp']
for col in drop_cols:
    if col in df.columns:
        df = df.drop(columns=[col])

# ── Clean Data ────────────────────────────────
print("[*] Cleaning infinite/NaN values...")
df.replace([np.inf, -np.inf], np.nan, inplace=True)
df.dropna(inplace=True)

df = preprocess_dataframe(df, '_label')

print(f"Total rows after cleaning: {len(df)}")
df.drop_duplicates(inplace=True)
print(f"Total rows after dropping duplicates: {len(df)}")

# ── Features and labels ───────────────────────
y         = df['_label'].values
X         = df.drop('_label', axis=1).values.astype(np.float32)
input_dim = X.shape[1]

# Capture feature_names before any numpy conversion
feature_names = list(df.drop('_label', axis=1).columns)

print(f"\nFeature count  : {input_dim}")
print(f"Normal samples (Total): {(y==0).sum()}")
print(f"Attack samples (Total): {(y==1).sum()}")

# ── 1. Train/test split FIRST ─────────────────
print("\nSplitting data...")
X_train_raw, X_test_raw, y_train_raw, y_test = train_test_split(
    X, y, 
    test_size=0.25, 
    random_state=42, 
    stratify=y
)

# ── 2. Balance ONLY the training data ─────────
normal_count = (y_train_raw == 0).sum()
attack_count = (y_train_raw == 1).sum()
ratio = max(normal_count, attack_count) / max(min(normal_count, attack_count), 1)

if ratio > 5:
    print(f"\nBalancing training data (ratio {ratio:.1f}x)...")
    
    X_train_df = pd.DataFrame(X_train_raw)
    X_train_df['_label'] = y_train_raw
    
    majority = X_train_df[X_train_df['_label'] == X_train_df['_label'].value_counts().idxmax()]
    minority = X_train_df[X_train_df['_label'] == X_train_df['_label'].value_counts().idxmin()]
    
    minority_up = resample(
        minority, 
        replace=True,
        n_samples=len(majority),
        random_state=42
    )
    
    balanced_train = pd.concat([majority, minority_up])
    y_train = balanced_train['_label'].values
    X_train_bal = balanced_train.drop('_label', axis=1).values.astype(np.float32)
    print(f"  Balanced training set to {len(X_train_bal)} samples")
else:
    X_train_bal = X_train_raw
    y_train = y_train_raw

# ── 3. Scale Features ─────────────────────────
print("\nScaling features...")
scaler = StandardScaler()

# Fit on training data ONLY, then transform both
X_train = scaler.fit_transform(X_train_bal)
X_test = scaler.transform(X_test_raw)

print(f"Train: {len(X_train)} | Test : {len(X_test)}")

X_tr_cnn = X_train.reshape(-1, input_dim, 1)
X_te_cnn = X_test.reshape(-1, input_dim, 1)

os.makedirs('plots', exist_ok=True)

# ═══════════════════════════════════════════════
# BAGGING — ANN MODELS
# ═══════════════════════════════════════════════
print("\n" + "="*55)
print(f"  BAGGING: TRAINING {N_ANN_BAGS} ANN MODELS")
print("="*55)

ann_models    = []
ann_bag_probs = []

for i in range(N_ANN_BAGS):
    print(f"\n  ANN Bag {i+1}/{N_ANN_BAGS}")

    X_bag, y_bag = bootstrap_sample(X_train, y_train, ratio=BAG_RATIO, random_state=42 + i * 7)

    noise_level = 0.05 + i * 0.03
    noise = noise_level * np.random.RandomState(i).randn(*X_bag.shape).astype(np.float32)
    X_bag_noisy = X_bag + noise

    print(f"  Bag size: {len(X_bag)} samples | Noise: {noise_level:.2f}")

    model = build_ann(input_dim=input_dim)
    hist  = model.fit(
        X_bag_noisy, y_bag,
        epochs=40,
        batch_size=256,
        validation_data=(X_test, y_test),
        callbacks=make_callbacks(patience=4),
        verbose=1)

    probs = model.predict(X_test, verbose=1)[:, 1]
    pred  = (probs > 0.5).astype(int)
    acc   = (pred == y_test).mean()
    print(f"  Bag {i+1} accuracy: {acc:.4f}")

    ann_models.append(model)
    ann_bag_probs.append(probs)

    model.save(f'ann_bag_{i}.h5')
    print(f"  Saved: ann_bag_{i}.h5")

    if i == 0:
        plot_training_history(hist, f'ANN Bag {i+1}', 'plots/history_ann.png')

# ═══════════════════════════════════════════════
# BAGGING — CNN MODELS
# ═══════════════════════════════════════════════
print("\n" + "="*55)
print(f"  BAGGING: TRAINING {N_CNN_BAGS} CNN MODELS")
print("="*55)

cnn_models    = []
cnn_bag_probs = []

for i in range(N_CNN_BAGS):
    print(f"\n  CNN Bag {i+1}/{N_CNN_BAGS}")

    X_bag, y_bag = bootstrap_sample(X_train, y_train, ratio=BAG_RATIO, random_state=100 + i * 13)

    noise_level = 0.04 + i * 0.02
    noise = noise_level * np.random.RandomState(100 + i).randn(*X_bag.shape).astype(np.float32)
    X_bag_noisy  = X_bag + noise
    X_bag_cnn    = X_bag_noisy.reshape(-1, input_dim, 1)

    print(f"  Bag size: {len(X_bag)} samples | Noise: {noise_level:.2f}")

    model = build_cnn(input_len=input_dim)
    hist  = model.fit(
        X_bag_cnn, y_bag,
        epochs=40,
        batch_size=256,
        validation_data=(X_te_cnn, y_test),
        callbacks=make_callbacks(patience=4),
        verbose=1)

    probs = model.predict(X_te_cnn, verbose=1)[:, 1]
    pred  = (probs > 0.5).astype(int)
    acc   = (pred == y_test).mean()
    print(f"  Bag {i+1} accuracy: {acc:.4f}")

    cnn_models.append(model)
    cnn_bag_probs.append(probs)

    model.save(f'cnn_bag_{i}.h5')
    print(f"  Saved: cnn_bag_{i}.h5")

    if i == 0:
        plot_training_history(hist, f'CNN Bag {i+1}', 'plots/history_cnn.png')

# ═══════════════════════════════════════════════
# PIPELINE MODEL (single — most important)
# ═══════════════════════════════════════════════
print("\n" + "="*55)
print("  TRAINING CNN->ANN PIPELINE")
print("="*55)

noise = 0.08 * np.random.randn(*X_train.shape).astype(np.float32)
X_tr_noisy = X_train + noise
X_tr_pipe  = X_tr_noisy.reshape(-1, input_dim, 1)

pipeline = build_cnn_ann_pipeline(input_len=input_dim)
hist_pipeline = pipeline.fit(
    X_tr_pipe, y_train,
    epochs=40,
    batch_size=256,
    validation_data=(X_te_cnn, y_test),
    callbacks=make_callbacks(patience=4),
    verbose=1)

pipeline_probs = pipeline.predict(X_te_cnn, verbose=1)[:, 1]
pipeline.save('pipeline_model.h5')

plot_training_history(hist_pipeline, 'CNN->ANN Pipeline', 'plots/history_pipeline.png')

# ═══════════════════════════════════════════════
# BAGGING ENSEMBLE PREDICTION
# ═══════════════════════════════════════════════
print("\n" + "="*55)
print("  BAGGING ENSEMBLE EVALUATION")
print("="*55)

# Average all bag predictions
all_bag_probs = ann_bag_probs + cnn_bag_probs + [pipeline_probs]

# Equal weight for all bags + pipeline
bag_ensemble_probs = np.mean(all_bag_probs, axis=0)

# Also compute weighted ensemble (pipeline gets more weight)
ann_avg  = np.mean(ann_bag_probs, axis=0)
cnn_avg  = np.mean(cnn_bag_probs, axis=0)
weighted_probs = (0.25 * ann_avg + 0.25 * cnn_avg + 0.50 * pipeline_probs)

bag_pred      = (bag_ensemble_probs > 0.5).astype(int)
weighted_pred = (weighted_probs > 0.5).astype(int)

print("\nBagging Ensemble (equal weights):")
print(classification_report(y_test, bag_pred, target_names=['Normal', 'Attack'], digits=4))

print("\nBagging Ensemble (weighted):")
print(classification_report(y_test, weighted_pred, target_names=['Normal', 'Attack'], digits=4))

# ── Per-bag accuracy report ───────────────────
print("\nPer-bag accuracy breakdown:")
for i, probs in enumerate(ann_bag_probs):
    p = (probs > 0.5).astype(int)
    print(f"  ANN Bag {i+1}: {(p==y_test).mean():.4f}")
for i, probs in enumerate(cnn_bag_probs):
    p = (probs > 0.5).astype(int)
    print(f"  CNN Bag {i+1}: {(p==y_test).mean():.4f}")
p = (pipeline_probs > 0.5).astype(int)
print(f"  Pipeline  : {(p==y_test).mean():.4f}")

# ── Confusion matrices ────────────────────────
print("\n" + "="*55)
print("  GENERATING PLOTS")
print("="*55)

plot_confusion_matrix(y_test, bag_pred, 'Bagging Ensemble', 'plots/cm_ensemble.png')
plot_confusion_matrix(y_test, weighted_pred, 'Weighted Bagging', 'plots/cm_pipeline.png')

# ANN average
ann_avg_pred = (ann_avg > 0.5).astype(int)
plot_confusion_matrix(y_test, ann_avg_pred, 'ANN Bags Average', 'plots/cm_ann.png')

# CNN average
cnn_avg_pred = (cnn_avg > 0.5).astype(int)
plot_confusion_matrix(y_test, cnn_avg_pred, 'CNN Bags Average', 'plots/cm_cnn.png')

# ROC curves
plot_roc_curves(
    y_test,
    {
        'ANN Bags'        : ann_avg,
        'CNN Bags'        : cnn_avg,
        'Pipeline'        : pipeline_probs,
        'Bagging Ensemble': bag_ensemble_probs,
        'Weighted Ensemble': weighted_probs,
    },
    'plots/roc_curves.png'
)

# Bag variance plot
plot_bag_variance(all_bag_probs, y_test, 'plots/bag_variance.png')

# ── Save metadata ─────────────────────────────
joblib.dump(scaler,    'scaler.pkl')
joblib.dump(input_dim, 'input_dim.pkl')
joblib.dump(feature_names, 'feature_names.pkl')
joblib.dump(N_ANN_BAGS, 'n_ann_bags.pkl')
joblib.dump(N_CNN_BAGS, 'n_cnn_bags.pkl')

print("\n" + "="*55)
print("  ALL MODELS SAVED SUCCESSFULLY")
print(f"  input_dim    : {input_dim}")
print(f"  ANN bags     : {N_ANN_BAGS} models")
print(f"  CNN bags     : {N_CNN_BAGS} models")
print(f"  Pipeline     : 1 model")
print(f"  Total models : {N_ANN_BAGS + N_CNN_BAGS + 1}")
print("\n  Files saved:")
for i in range(N_ANN_BAGS):
    print(f"  ann_bag_{i}.h5")
for i in range(N_CNN_BAGS):
    print(f"  cnn_bag_{i}.h5")
print(f"  pipeline_model.h5")
print(f"  scaler.pkl")
print(f"  input_dim.pkl")
print(f"  feature_names.pkl")
print(f"  n_ann_bags.pkl")
print(f"  n_cnn_bags.pkl")
print("="*55)