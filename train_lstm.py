#!/usr/bin/env python3
"""
LSTM Model Training Script for Malware Detection.

This script trains the LSTM model on malware and benign samples.
"""

import os
import sys
import argparse
import numpy as np
import torch
import torch.nn as nn
from torch.utils.data import Dataset, DataLoader
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from ai.lstm_detector import (
    MalwareLSTM, ByteNGramExtractor, MalwareDataset,
    train_lstm_model as base_train
)


def prepare_dataset(data_dir: str, output_dir: str = "ai_model/dataset/"):
    """
    Prepare training dataset from raw malware/benign samples.
    
    Args:
        data_dir: Directory containing malware/ and benign/ subdirs
        output_dir: Where to save processed dataset
    """
    print("[*] Preparing training dataset...")
    
    malware_dir = os.path.join(data_dir, "malware")
    benign_dir = os.path.join(data_dir, "benign")
    
    malware_files = []
    benign_files = []
    
    if os.path.exists(malware_dir):
        malware_files = [
            os.path.join(malware_dir, f)
            for f in os.listdir(malware_dir)
            if os.path.isfile(os.path.join(malware_dir, f))
        ]
    
    if os.path.exists(benign_dir):
        benign_files = [
            os.path.join(benign_dir, f)
            for f in os.listdir(benign_dir)
            if os.path.isfile(os.path.join(benign_dir, f))
        ]
    
    print(f"    Malware samples: {len(malware_files)}")
    print(f"    Benign samples: {len(benign_files)}")
    
    if not malware_files or not benign_files:
        print("[!] Need both malware and benign samples to train")
        return False
    
    # Extract features for all files
    extractor = ByteNGramExtractor()
    
    print("[*] Extracting features from malware samples...")
    malware_features = []
    for i, f in enumerate(malware_files):
        if i % 100 == 0:
            print(f"    Progress: {i}/{len(malware_files)}")
        try:
            features = extractor.extract_from_file(f)
            malware_features.append(features)
        except Exception as e:
            print(f"    Error processing {f}: {e}")
    
    print("[*] Extracting features from benign samples...")
    benign_features = []
    for i, f in enumerate(benign_files):
        if i % 100 == 0:
            print(f"    Progress: {i}/{len(benign_files)}")
        try:
            features = extractor.extract_from_file(f)
            benign_features.append(features)
        except Exception as e:
            print(f"    Error processing {f}: {e}")
    
    # Convert to numpy arrays
    X_malware = np.array(malware_features)
    X_benign = np.array(benign_features)
    y_malware = np.ones(len(X_malware))
    y_benign = np.zeros(len(X_benign))
    
    # Combine and split
    X = np.vstack([X_malware, X_benign])
    y = np.concatenate([y_malware, y_benign])
    
    # Shuffle
    indices = np.random.permutation(len(X))
    X = X[indices]
    y = y[indices]
    
    # Train/val/test split (70/15/15)
    n = len(X)
    train_end = int(0.7 * n)
    val_end = int(0.85 * n)
    
    X_train, X_val, X_test = X[:train_end], X[train_end:val_end], X[val_end:]
    y_train, y_val, y_test = y[:train_end], y[train_end:val_end], y[val_end:]
    
    # Save
    os.makedirs(output_dir, exist_ok=True)
    np.save(os.path.join(output_dir, "X_train.npy"), X_train)
    np.save(os.path.join(output_dir, "X_val.npy"), X_val)
    np.save(os.path.join(output_dir, "X_test.npy"), X_test)
    np.save(os.path.join(output_dir, "y_train.npy"), y_train)
    np.save(os.path.join(output_dir, "y_val.npy"), y_val)
    np.save(os.path.join(output_dir, "y_test.npy"), y_test)
    
    print(f"[+] Dataset prepared:")
    print(f"    Train: {len(X_train)} samples")
    print(f"    Val: {len(X_val)} samples")
    print(f"    Test: {len(X_test)} samples")
    
    return True


def train_with_prepared_data(
    dataset_dir: str = "ai_model/dataset/",
    model_save_path: str = "ai_model/malware_lstm.pt",
    epochs: int = 50,
    batch_size: int = 64,
    learning_rate: float = 0.001
):
    """
    Train LSTM using pre-processed dataset.
    """
    print("[*] Loading pre-processed dataset...")
    
    X_train = np.load(os.path.join(dataset_dir, "X_train.npy"))
    X_val = np.load(os.path.join(dataset_dir, "X_val.npy"))
    X_test = np.load(os.path.join(dataset_dir, "X_test.npy"))
    y_train = np.load(os.path.join(dataset_dir, "y_train.npy"))
    y_val = np.load(os.path.join(dataset_dir, "y_val.npy"))
    y_test = np.load(os.path.join(dataset_dir, "y_test.npy"))
    
    print(f"    Train: {len(X_train)} | Val: {len(X_val)} | Test: {len(X_test)}")
    
    # Convert to tensors
    X_train_t = torch.LongTensor(X_train)
    X_val_t = torch.LongTensor(X_val)
    X_test_t = torch.LongTensor(X_test)
    y_train_t = torch.FloatTensor(y_train)
    y_val_t = torch.FloatTensor(y_val)
    y_test_t = torch.FloatTensor(y_test)
    
    # Create data loaders
    train_dataset = torch.utils.data.TensorDataset(X_train_t, y_train_t)
    val_dataset = torch.utils.data.TensorDataset(X_val_t, y_val_t)
    test_dataset = torch.utils.data.TensorDataset(X_test_t, y_test_t)
    
    train_loader = DataLoader(train_dataset, batch_size=batch_size, shuffle=True)
    val_loader = DataLoader(val_dataset, batch_size=batch_size)
    test_loader = DataLoader(test_dataset, batch_size=batch_size)
    
    # Initialize model
    device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')
    print(f"[*] Training on: {device}")
    
    model = MalwareLSTM(
        vocab_size=256,
        embedding_dim=64,
        hidden_dim=128,
        num_layers=2,
        dropout=0.3,
        bidirectional=True
    ).to(device)
    
    criterion = nn.BCELoss()
    optimizer = torch.optim.Adam(model.parameters(), lr=learning_rate)
    scheduler = torch.optim.lr_scheduler.ReduceLROnPlateau(
        optimizer, mode='max', factor=0.5, patience=3, verbose=True
    )
    
    best_val_acc = 0.0
    best_model_state = None
    
    print(f"[*] Starting training for {epochs} epochs...\n")
    
    for epoch in range(epochs):
        # Training
        model.train()
        train_loss = 0.0
        train_correct = 0
        train_total = 0
        
        for features, labels in train_loader:
            features, labels = features.to(device), labels.to(device)
            
            optimizer.zero_grad()
            outputs = model(features)
            loss = criterion(outputs, labels)
            loss.backward()
            optimizer.step()
            
            train_loss += loss.item()
            predictions = (outputs >= 0.5).float()
            train_correct += (predictions == labels).sum().item()
            train_total += labels.size(0)
        
        # Validation
        model.eval()
        val_correct = 0
        val_total = 0
        val_loss = 0.0
        
        with torch.no_grad():
            for features, labels in val_loader:
                features, labels = features.to(device), labels.to(device)
                outputs = model(features)
                loss = criterion(outputs, labels)
                val_loss += loss.item()
                predictions = (outputs >= 0.5).float()
                val_correct += (predictions == labels).sum().item()
                val_total += labels.size(0)
        
        train_acc = train_correct / train_total
        val_acc = val_correct / val_total
        
        scheduler.step(val_acc)
        
        # Save best model
        if val_acc > best_val_acc:
            best_val_acc = val_acc
            best_model_state = model.state_dict().copy()
        
        print(f"Epoch {epoch+1:3d}/{epochs} | "
              f"Loss: {train_loss/len(train_loader):.4f} | "
              f"Train Acc: {train_acc:.4f} | "
              f"Val Acc: {val_acc:.4f}")
    
    # Load best model and evaluate on test set
    print("\n[*] Evaluating on test set...")
    model.load_state_dict(best_model_state)
    model.eval()
    
    test_correct = 0
    test_total = 0
    all_predictions = []
    all_labels = []
    
    with torch.no_grad():
        for features, labels in test_loader:
            features, labels = features.to(device), labels.to(device)
            outputs = model(features)
            predictions = (outputs >= 0.5).float()
            test_correct += (predictions == labels).sum().item()
            test_total += labels.size(0)
            all_predictions.extend(predictions.cpu().numpy())
            all_labels.extend(labels.cpu().numpy())
    
    test_acc = test_correct / test_total
    print(f"\n[+] Final Test Accuracy: {test_acc:.4f}")
    
    # Calculate additional metrics
    tp = sum(1 for p, l in zip(all_predictions, all_labels) if p == 1 and l == 1)
    tn = sum(1 for p, l in zip(all_predictions, all_labels) if p == 0 and l == 0)
    fp = sum(1 for p, l in zip(all_predictions, all_labels) if p == 1 and l == 0)
    fn = sum(1 for p, l in zip(all_predictions, all_labels) if p == 0 and l == 1)
    
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0
    
    print(f"[+] Precision: {precision:.4f}")
    print(f"[+] Recall: {recall:.4f}")
    print(f"[+] F1 Score: {f1:.4f}")
    
    # Save model
    os.makedirs(os.path.dirname(model_save_path), exist_ok=True)
    torch.save(best_model_state, model_save_path)
    print(f"\n[+] Model saved to: {model_save_path}")
    
    # Save model metadata
    metadata = {
        'test_accuracy': float(test_acc),
        'precision': float(precision),
        'recall': float(recall),
        'f1_score': float(f1),
        'epochs_trained': epochs,
        'train_samples': len(X_train),
        'val_samples': len(X_val),
        'test_samples': len(X_test),
        'timestamp': datetime.now().isoformat()
    }
    
    import json
    metadata_path = model_save_path.replace('.pt', '_metadata.json')
    with open(metadata_path, 'w') as f:
        json.dump(metadata, f, indent=2)
    print(f"[+] Metadata saved to: {metadata_path}")
    
    return metadata


def main():
    parser = argparse.ArgumentParser(description="Train LSTM Malware Detector")
    parser.add_argument('--data-dir', default='training_data/', help='Raw training data directory')
    parser.add_argument('--prepared-dir', default='ai_model/dataset/', help='Pre-processed dataset')
    parser.add_argument('--model-path', default='ai_model/malware_lstm.pt', help='Model save path')
    parser.add_argument('--epochs', type=int, default=50, help='Training epochs')
    parser.add_argument('--batch-size', type=int, default=64, help='Batch size')
    parser.add_argument('--lr', type=float, default=0.001, help='Learning rate')
    parser.add_argument('--prepare-only', action='store_true', help='Only prepare dataset')
    parser.add_argument('--train-only', action='store_true', help='Skip dataset preparation')
    
    args = parser.parse_args()
    
    print("=" * 60)
    print("MalwareForge LSTM Training")
    print("=" * 60)
    
    if not args.train_only:
        if not prepare_dataset(args.data_dir, args.prepared_dir):
            print("[!] Dataset preparation failed")
            sys.exit(1)
        
        if args.prepare_only:
            print("[+] Dataset preparation complete (--prepare-only set)")
            sys.exit(0)
    
    metadata = train_with_prepared_data(
        dataset_dir=args.prepared_dir,
        model_save_path=args.model_path,
        epochs=args.epochs,
        batch_size=args.batch_size,
        learning_rate=args.lr
    )
    
    print("\n" + "=" * 60)
    print("Training Complete!")
    print("=" * 60)


if __name__ == '__main__':
    main()
