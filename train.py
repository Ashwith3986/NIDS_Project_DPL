import pandas as pd
import numpy as np
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.model_selection import train_test_split
from sklearn.metrics import (classification_report,
    confusion_matrix, roc_curve, auc)
from sklearn.utils import resample
from models import build_ann, build_cnn, build_cnn_ann_pipeline
import joblib
import glob
import os
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import seaborn as sns
from tensorflow.keras.callbacks import (EarlyStopping,
    ReduceLROnPlateau)

# ── Universal label definitions ──────────────
LABEL_CANDIDATES = [
    'label', 'Label', 'LABEL', 'class', 'Class',
    'CLASS', 'attack', 'Attack', 'category',
    'Category', 'target', 'Target', ' Label'
]
NORMAL_LABELS = [
    'normal', 'NORMAL', 'Normal', 'BENIGN',
    'Benign', 'benign', '0', 'background',
    'Background', 'legitimate', 'Legitimate'
]
NSL_KDD_COLS = [
    'duration','protocol_type','service','flag',
    'src_bytes','dst_bytes','land','wrong_fragment',
    'urgent','hot','num_failed_logins','logged_in',
    'num_compromised','root_shell','su_attempted',
    'num_root','num_file_creations','num_shells',
    'num_access_files','num_outbound_cmds',
    'is_host_login','is_guest_login','count',
    'srv_count','serror_rate','srv_serror_rate',
    'rerror_rate','srv_rerror_rate','same_srv_rate',
    'diff_srv_rate','srv_diff_host_rate',
    'dst_host_count','dst_host_srv_count',
    'dst_host_same_srv_rate','dst_host_diff_srv_rate',
    'dst_host_same_src_port_rate',
    'dst_host_srv_diff_host_rate',
    'dst_host_serror_rate','dst_host_srv_serror_rate',
    'dst_host_rerror_rate','dst_host_srv_rerror_rate',
    'label','difficulty'
]

def find_label_column(df):
    for candidate in LABEL_CANDIDATES:
        if candidate in df.columns:
            return candidate
    for col in df.columns:
        if col.strip().lower() in ['label', 'class',
                                    'attack', 'category']:
            return col
    return None

def encode_labels(series):
    labels = series.astype(str).str.strip()
    try:
        numeric = labels.astype(float).astype(int)
        if set(numeric.unique()).issubset({0, 1}):
            return numeric
        return (numeric != 0).astype(int)
    except ValueError:
        pass
    return (~labels.isin(NORMAL_LABELS)).astype(int)

def load_single_file(filepath):
    filename = os.path.basename(filepath)
    print(f"\n  Loading: {filename}")
    try:
        df = pd.read_csv(filepath, encoding='utf-8',
                         low_memory=False)
        label_col = find_label_column(df)
        if label_col is None:
            df = pd.read_csv(filepath,
                             names=NSL_KDD_COLS,
                             encoding='utf-8',
                             low_memory=False)
            label_col = 'label'
    except Exception as e:
        print(f"  Error: {e}")
        return None, None
    print(f"  Rows     : {len(df)}")
    print(f"  Label col: {label_col}")
    df['_label'] = encode_labels(df[label_col])
    df = df.drop(columns=[label_col])
    if 'difficulty' in df.columns:
        df = df.drop(columns=['difficulty'])
    return df, '_label'

def preprocess_dataframe(df, label_col):
    cat_cols = df.select_dtypes(
        include=['object']).columns.tolist()
    if label_col in cat_cols:
        cat_cols.remove(label_col)
    le = LabelEncoder()
    for col in cat_cols:
        try:
            df[col] = le.fit_transform(
                df[col].astype(str))
        except Exception:
            df = df.drop(columns=[col])
    df = df.apply(pd.to_numeric, errors='coerce')
    df.replace([np.inf, -np.inf], np.nan, inplace=True)
    df.dropna(inplace=True)
    return df

# ── Evaluation plots ─────────────────────────
def plot_confusion_matrix(y_true, y_pred,
                           model_name, save_path):
    cm  = confusion_matrix(y_true, y_pred)
    fig, ax = plt.subplots(figsize=(6, 5))
    sns.heatmap(cm, annot=True, fmt='d',
                cmap='Blues', ax=ax,
                xticklabels=['Normal', 'Attack'],
                yticklabels=['Normal', 'Attack'])
    ax.set_title(f'{model_name} — Confusion Matrix',
                 fontsize=13)
    ax.set_ylabel('True Label')
    ax.set_xlabel('Predicted Label')
    plt.tight_layout()
    plt.savefig(save_path, dpi=150)
    plt.close()
    print(f"  Saved: {save_path}")

def plot_roc_curves(y_test, probs_dict, save_path):
    fig, ax = plt.subplots(figsize=(8, 6))
    colors = ['#3b82f6', '#10b981', '#f59e0b']
    for (name, probs), color in zip(
            probs_dict.items(), colors):
        fpr, tpr, _ = roc_curve(y_test, probs)
        roc_auc     = auc(fpr, tpr)
        ax.plot(fpr, tpr, color=color, linewidth=2,
                label=f'{name} (AUC = {roc_auc:.3f})')
    ax.plot([0,1],[0,1],'k--', linewidth=1,
            label='Random (AUC = 0.500)')
    ax.set_xlim([0.0, 1.0])
    ax.set_ylim([0.0, 1.05])
    ax.set_xlabel('False Positive Rate', fontsize=12)
    ax.set_ylabel('True Positive Rate', fontsize=12)
    ax.set_title('ROC Curves — All Models',
                 fontsize=13)
    ax.legend(loc='lower right', fontsize=10)
    ax.grid(True, alpha=0.3)
    plt.tight_layout()
    plt.savefig(save_path, dpi=150)
    plt.close()
    print(f"  Saved: {save_path}")

def plot_training_history(history, model_name,
                           save_path):
    fig, (ax1, ax2) = plt.subplots(1, 2,
                                    figsize=(12, 4))
    ax1.plot(history.history['accuracy'],
             label='Train', color='#3b82f6')
    ax1.plot(history.history['val_accuracy'],
             label='Validation', color='#10b981')
    ax1.set_title(f'{model_name} — Accuracy')
    ax1.set_xlabel('Epoch')
    ax1.set_ylabel('Accuracy')
    ax1.legend()
    ax1.grid(True, alpha=0.3)
    ax2.plot(history.history['loss'],
             label='Train', color='#3b82f6')
    ax2.plot(history.history['val_loss'],
             label='Validation', color='#10b981')
    ax2.set_title(f'{model_name} — Loss')
    ax2.set_xlabel('Epoch')
    ax2.set_ylabel('Loss')
    ax2.legend()
    ax2.grid(True, alpha=0.3)
    plt.tight_layout()
    plt.savefig(save_path, dpi=150)
    plt.close()
    print(f"  Saved: {save_path}")

# ── Load all dataset files ───────────────────
print("=" * 55)
print("  UNIVERSAL IDS DATASET LOADER")
print("=" * 55)

all_files = glob.glob('*.csv') + glob.glob('*.txt')
print(f"\nFound {len(all_files)} files: {all_files}")

if len(all_files) == 0:
    raise FileNotFoundError(
        "No dataset files found!")

all_dfs = []
for filepath in all_files:
    df_loaded, label_col = load_single_file(filepath)
    if df_loaded is not None:
        df_proc = preprocess_dataframe(
            df_loaded, label_col)
        if len(df_proc) > 0:
            all_dfs.append(df_proc)

if len(all_dfs) == 0:
    raise ValueError("No data loaded!")

# ── Combine ──────────────────────────────────
print("\nCombining datasets...")
df = pd.concat(all_dfs, ignore_index=True)
df.fillna(0, inplace=True)
print(f"Total rows: {len(df)}")

# ── Features and labels ──────────────────────
y = df['_label'].values
X = df.drop('_label', axis=1).values.astype(
    np.float32)
input_dim = X.shape[1]

print(f"\nFeature count  : {input_dim}")
print(f"Normal samples : {(y==0).sum()}")
print(f"Attack samples : {(y==1).sum()}")

# ── Balance if heavily imbalanced ────────────
normal_count = (y == 0).sum()
attack_count = (y == 1).sum()
ratio = max(normal_count, attack_count) / max(
        min(normal_count, attack_count), 1)

if ratio > 10:
    print(f"\nBalancing (ratio {ratio:.1f}x)...")
    X_df = pd.DataFrame(X)
    X_df['_label'] = y
    majority = X_df[
        X_df['_label'] ==
        X_df['_label'].value_counts().idxmax()]
    minority = X_df[
        X_df['_label'] ==
        X_df['_label'].value_counts().idxmin()]
    minority_up = resample(
        minority, replace=True,
        n_samples=len(majority),
        random_state=42)
    balanced   = pd.concat([majority, minority_up])
    y = balanced['_label'].values
    X = balanced.drop('_label',
                      axis=1).values.astype(
        np.float32)

# ── Scale ────────────────────────────────────
print("\nScaling features...")
scaler    = StandardScaler()
X_scaled  = scaler.fit_transform(X)

# ── Add noise to prevent overfitting ─────────
print("Adding noise to prevent overfitting...")
noise     = 0.05 * np.random.randn(
    *X_scaled.shape).astype(np.float32)
X_noisy   = X_scaled + noise

# ── Split ────────────────────────────────────
X_train, X_test, y_train, y_test = train_test_split(
    X_noisy, y, test_size=0.2,
    random_state=42, stratify=y)

print(f"Train: {len(X_train)} | Test: {len(X_test)}")

X_tr_cnn  = X_train.reshape(-1, input_dim, 1)
X_te_cnn  = X_test.reshape(-1, input_dim, 1)

# ── Callbacks ────────────────────────────────
callbacks = [
    EarlyStopping(
        monitor='val_loss',
        patience=5,
        restore_best_weights=True,
        verbose=1
    ),
    ReduceLROnPlateau(
        monitor='val_loss',
        factor=0.5,
        patience=3,
        min_lr=1e-6,
        verbose=1
    )
]

# ── Train ANN ────────────────────────────────
print("\n" + "="*55)
print("  TRAINING STANDALONE ANN")
print("="*55)
ann     = build_ann(input_dim=input_dim)
hist_ann = ann.fit(
    X_train, y_train,
    epochs=50, batch_size=256,
    validation_data=(X_test, y_test),
    callbacks=callbacks)

# ── Train CNN ────────────────────────────────
print("\n" + "="*55)
print("  TRAINING STANDALONE CNN")
print("="*55)
cnn     = build_cnn(input_len=input_dim)
hist_cnn = cnn.fit(
    X_tr_cnn, y_train,
    epochs=50, batch_size=256,
    validation_data=(X_te_cnn, y_test),
    callbacks=callbacks)

# ── Train Pipeline ────────────────────────────
print("\n" + "="*55)
print("  TRAINING CNN -> ANN PIPELINE")
print("="*55)
pipeline     = build_cnn_ann_pipeline(
    input_len=input_dim)
hist_pipeline = pipeline.fit(
    X_tr_cnn, y_train,
    epochs=50, batch_size=256,
    validation_data=(X_te_cnn, y_test),
    callbacks=callbacks)

# ── Evaluate ─────────────────────────────────
print("\n" + "="*55)
print("  EVALUATION RESULTS")
print("="*55)

ann_probs      = ann.predict(
    X_test, verbose=0)[:, 1]
cnn_probs      = cnn.predict(
    X_te_cnn, verbose=0)[:, 1]
pipeline_probs = pipeline.predict(
    X_te_cnn, verbose=0)[:, 1]
ensemble_probs = (0.2 * ann_probs +
                  0.2 * cnn_probs +
                  0.6 * pipeline_probs)

ann_pred      = (ann_probs > 0.5).astype(int)
cnn_pred      = (cnn_probs > 0.5).astype(int)
pipeline_pred = (pipeline_probs > 0.5).astype(int)
ensemble_pred = (ensemble_probs > 0.5).astype(int)

print("\nANN Results:")
print(classification_report(y_test, ann_pred,
      target_names=['Normal', 'Attack']))

print("\nCNN Results:")
print(classification_report(y_test, cnn_pred,
      target_names=['Normal', 'Attack']))

print("\nCNN->ANN Pipeline Results:")
print(classification_report(y_test, pipeline_pred,
      target_names=['Normal', 'Attack']))

print("\nFinal Ensemble Results:")
print(classification_report(y_test, ensemble_pred,
      target_names=['Normal', 'Attack']))

# ── Generate evaluation plots ─────────────────
print("\n" + "="*55)
print("  GENERATING EVALUATION PLOTS")
print("="*55)

os.makedirs('plots', exist_ok=True)

# Confusion matrices
plot_confusion_matrix(
    y_test, ann_pred, 'ANN',
    'plots/cm_ann.png')
plot_confusion_matrix(
    y_test, cnn_pred, 'CNN',
    'plots/cm_cnn.png')
plot_confusion_matrix(
    y_test, pipeline_pred, 'CNN->ANN Pipeline',
    'plots/cm_pipeline.png')
plot_confusion_matrix(
    y_test, ensemble_pred, 'Ensemble',
    'plots/cm_ensemble.png')

# ROC curves
plot_roc_curves(
    y_test,
    {'ANN'     : ann_probs,
     'CNN'     : cnn_probs,
     'Pipeline': pipeline_probs,
     'Ensemble': ensemble_probs},
    'plots/roc_curves.png')

# Training history
plot_training_history(
    hist_ann,      'ANN',
    'plots/history_ann.png')
plot_training_history(
    hist_cnn,      'CNN',
    'plots/history_cnn.png')
plot_training_history(
    hist_pipeline, 'CNN->ANN Pipeline',
    'plots/history_pipeline.png')

# ── Save all models ───────────────────────────
ann.save('ann_model.h5')
cnn.save('cnn_model.h5')
pipeline.save('pipeline_model.h5')
joblib.dump(scaler,    'scaler.pkl')
joblib.dump(input_dim, 'input_dim.pkl')
joblib.dump(list(df.drop('_label',
                          axis=1).columns),
            'feature_names.pkl')

print("\n" + "="*55)
print("  ALL MODELS SAVED SUCCESSFULLY")
print(f"  input_dim         : {input_dim}")
print(f"  ann_model.h5      - saved")
print(f"  cnn_model.h5      - saved")
print(f"  pipeline_model.h5 - saved")
print(f"  scaler.pkl        - saved")
print(f"  input_dim.pkl     - saved")
print(f"  feature_names.pkl - saved")
print("\n  EVALUATION PLOTS saved in plots/ folder:")
print(f"  plots/cm_ann.png")
print(f"  plots/cm_cnn.png")
print(f"  plots/cm_pipeline.png")
print(f"  plots/cm_ensemble.png")
print(f"  plots/roc_curves.png")
print(f"  plots/history_ann.png")
print(f"  plots/history_cnn.png")
print(f"  plots/history_pipeline.png")
print("="*55)
