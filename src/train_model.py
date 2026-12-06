
from pathlib import Path

import pandas as pd
import joblib

from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    classification_report,
    confusion_matrix
)


# ==========================================
# 1. PROJECT CONFIGURATION
# ==========================================

BASE_DIR = Path.home() / "linux-attack-detection"

DATA_FILE = BASE_DIR / "data" / "features.csv"
MODEL_FILE = BASE_DIR / "models" / "random_forest_model.joblib"

FEATURE_COLUMNS = [
    "packet_count",
    "syn_count",
    "unique_dst_ports",
    "total_bytes"
]

CLASS_NAMES = [
    "normal",
    "port_scan",
    "syn_flood"
]

RANDOM_STATE = 42
TEST_SIZE = 0.33


# ==========================================
# 2. LOAD AND VALIDATE DATASET
# ==========================================

def load_dataset():

    print("Loading dataset...")

    if not DATA_FILE.exists():
        raise FileNotFoundError(f"Dataset not found: {DATA_FILE}")

    df = pd.read_csv(DATA_FILE)

    required_columns = [
        "pcap_file",
        "source_ip",
        "window_start_s",
        "packet_count",
        "syn_count",
        "unique_dst_ports",
        "total_bytes",
        "label"
    ]

    missing = set(required_columns) - set(df.columns)

    if missing:
        raise ValueError(f"Missing columns: {missing}")

    df[FEATURE_COLUMNS] = df[FEATURE_COLUMNS].apply(
        pd.to_numeric, errors="coerce"
    )

    df = df.dropna(
        subset=FEATURE_COLUMNS + ["label", "pcap_file"]
    ).copy()

    df["label"] = df["label"].astype(str)
    df["pcap_file"] = df["pcap_file"].astype(str)

    if set(df["label"].unique()) != set(CLASS_NAMES):
        raise ValueError("Dataset does not contain all three classes.")

    print(f"Total dataset rows: {len(df)}")

    return df


# ==========================================
# 3. SPLIT DATA BY PCAP FILE
# ==========================================

def split_dataset(df):

    print("\nSplitting dataset by PCAP file...")

    train_files = []
    test_files = []

    for label in CLASS_NAMES:

        class_files = sorted(
            df.loc[df["label"] == label, "pcap_file"].unique()
        )

        if len(class_files) < 2:
            raise ValueError(
                f"Not enough PCAP files for class: {label}"
            )

        train, test = train_test_split(
            class_files,
            test_size=TEST_SIZE,
            random_state=RANDOM_STATE
        )

        train_files.extend(train)
        test_files.extend(test)

    train_df = df[df["pcap_file"].isin(train_files)].copy()
    test_df = df[df["pcap_file"].isin(test_files)].copy()

    # Prevent the same PCAP file appearing in both sets
    assert set(train_files).isdisjoint(set(test_files))

    print("\nTraining PCAP files:", sorted(train_files))
    print("Testing PCAP files:", sorted(test_files))

    print("\nTraining rows per class:")
    print(train_df["label"].value_counts())

    print("\nTesting rows per class:")
    print(test_df["label"].value_counts())

    return train_df, test_df, train_files, test_files


# ==========================================
# 4. TRAIN RANDOM FOREST
# ==========================================

def train_model(X_train, y_train):

    print("\nTraining Random Forest...")

    model = RandomForestClassifier(
        n_estimators=300,
        random_state=RANDOM_STATE,
        class_weight="balanced_subsample",
        n_jobs=-1
    )

    model.fit(X_train, y_train)

    print("Model training completed!")

    return model


# ==========================================
# 5. EVALUATE MODEL
# ==========================================

def evaluate_model(model, X_test, y_test):

    print("\n========== MODEL EVALUATION ==========")

    predictions = model.predict(X_test)

    accuracy = accuracy_score(y_test, predictions)

    balanced_accuracy = balanced_accuracy_score(
        y_test, predictions
    )

    print(f"\nAccuracy: {accuracy * 100:.2f}%")

    print(
        f"Balanced Accuracy: {balanced_accuracy * 100:.2f}%"
    )

    print("\nClassification Report:")

    print(
        classification_report(
            y_test,
            predictions,
            labels=CLASS_NAMES,
            target_names=CLASS_NAMES,
            zero_division=0
        )
    )

    print("Confusion Matrix:")
    print("Rows = Actual, Columns = Predicted")

    matrix = confusion_matrix(
        y_test,
        predictions,
        labels=CLASS_NAMES
    )

    print(
        pd.DataFrame(
            matrix,
            index=CLASS_NAMES,
            columns=CLASS_NAMES
        )
    )

    return accuracy, balanced_accuracy


# ==========================================
# 6. FEATURE IMPORTANCE
# ==========================================

def show_feature_importance(model):

    print("\n========== FEATURE IMPORTANCE ==========")

    importance = pd.Series(
        model.feature_importances_,
        index=FEATURE_COLUMNS
    ).sort_values(ascending=False)

    print(importance.to_string())


# ==========================================
# 7. SAVE TRAINED MODEL
# ==========================================

def save_model(model, train_files, test_files):

    MODEL_FILE.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    model_artifact = {
        "model": model,
        "feature_columns": FEATURE_COLUMNS,
        "class_names": CLASS_NAMES,
        "window_size_seconds": 1,
        "train_pcap_files": sorted(train_files),
        "test_pcap_files": sorted(test_files)
    }

    joblib.dump(model_artifact, MODEL_FILE)

    print("\nModel saved successfully!")
    print(f"Location: {MODEL_FILE}")


# ==========================================
# 8. MAIN FUNCTION
# ==========================================

def main():

    df = load_dataset()

    train_df, test_df, train_files, test_files = (
        split_dataset(df)
    )

    # Only the four numerical features go to the model.
    # PCAP filename, IP address and timestamp are metadata.
    X_train = train_df[FEATURE_COLUMNS]
    y_train = train_df["label"]

    X_test = test_df[FEATURE_COLUMNS]
    y_test = test_df["label"]

    model = train_model(X_train, y_train)

    evaluate_model(model, X_test, y_test)

    show_feature_importance(model)

    save_model(model, train_files, test_files)


if __name__ == "__main__":
    main()
