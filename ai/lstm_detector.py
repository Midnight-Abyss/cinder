"""
LSTM-based Malware Detection using Byte-Level N-gram Features.

This module implements a Long Short-Term Memory neural network for classifying
malware vs benign files based on byte-level feature extraction.
"""

import os
import numpy as np
import torch
import torch.nn as nn
from torch.utils.data import Dataset, DataLoader
from typing import List, Tuple, Optional, Dict
from dataclasses import dataclass
import pickle
import json
from collections import Counter


# ============== LSTM MODEL ARCHITECTURE ==============

class MalwareLSTM(nn.Module):
    """
    Bidirectional LSTM for malware classification.
    
    Takes byte-level n-gram features as input and outputs a probability
    of the file being malicious.
    """
    
    def __init__(
        self,
        vocab_size: int = 256,  # 256 possible byte values
        embedding_dim: int = 64,
        hidden_dim: int = 128,
        num_layers: int = 2,
        dropout: float = 0.3,
        bidirectional: bool = True
    ):
        super(MalwareLSTM, self).__init__()
        
        self.embedding = nn.Embedding(vocab_size, embedding_dim, padding_idx=0)
        self.dropout = nn.Dropout(dropout)
        
        self.lstm = nn.LSTM(
            input_size=embedding_dim,
            hidden_size=hidden_dim,
            num_layers=num_layers,
            batch_first=True,
            dropout=dropout if num_layers > 1 else 0,
            bidirectional=bidirectional
        )
        
        lstm_output_dim = hidden_dim * 2 if bidirectional else hidden_dim
        
        # Multiple fully connected layers for classification
        self.fc1 = nn.Linear(lstm_output_dim, 64)
        self.fc2 = nn.Linear(64, 16)
        self.fc3 = nn.Linear(16, 1)
        
        self.relu = nn.ReLU()
        self.sigmoid = nn.Sigmoid()
    
    def forward(self, x):
        # x shape: (batch, seq_length)
        embedded = self.embedding(x)  # (batch, seq_length, embedding_dim)
        embedded = self.dropout(embedded)
        
        lstm_out, (hidden, cell) = self.lstm(embedded)
        
        # Use the last hidden state from both directions
        # hidden shape: (num_layers * 2, batch, hidden_dim)
        # Concatenate forward and backward for the last layer
        if self.lstm.bidirectional:
            last_hidden = torch.cat((hidden[-2], hidden[-1]), dim=1)
        else:
            last_hidden = hidden[-1]
        
        x = self.relu(self.fc1(last_hidden))
        x = self.dropout(x)
        x = self.relu(self.fc2(x))
        x = self.dropout(x)
        x = self.fc3(x)
        
        return self.sigmoid(x).squeeze()


# ============== FEATURE EXTRACTION ==============

class ByteNGramExtractor:
    """
    Extracts byte-level n-gram features from binary files.
    
    Converts raw bytes into fixed-length sequences suitable for LSTM input.
    """
    
    def __init__(
        self,
        ngram_size: int = 4,
        max_sequence_length: int = 1024,
        vocab_size: int = 256
    ):
        self.ngram_size = ngram_size
        self.max_sequence_length = max_sequence_length
        self.vocab_size = vocab_size
    
    def extract_from_file(self, file_path: str, sample_size: int = 65536) -> np.ndarray:
        """
        Extract n-gram features from a file.
        
        Args:
            file_path: Path to the file to analyze
            sample_size: Maximum bytes to read (None for full file)
        
        Returns:
            numpy array of byte indices suitable for LSTM input
        """
        try:
            with open(file_path, 'rb') as f:
                data = f.read(sample_size)
            return self.extract_from_bytes(data)
        except Exception as e:
            print(f"Error extracting features from {file_path}: {e}")
            return np.zeros(self.max_sequence_length, dtype=np.int64)
    
    def extract_from_bytes(self, data: bytes) -> np.ndarray:
        """
        Convert bytes to n-gram sequence.
        
        Each n-gram is converted to a single index (hashing trick).
        """
        if len(data) == 0:
            return np.zeros(self.max_sequence_length, dtype=np.int64)
        
        # Pad data if necessary
        if len(data) < self.ngram_size:
            data = data + b'\x00' * (self.ngram_size - len(data))
        
        # Extract n-grams and convert to indices
        ngrams = []
        data_len = len(data)
        ngram_count = data_len - self.ngram_size + 1
        
        for i in range(ngram_count):
            ngram = data[i:i + self.ngram_size]
            # Convert n-gram to index using hashing trick
            idx = sum(byte * (256 ** (self.ngram_size - 1 - j)) 
                     for j, byte in enumerate(ngram)) % self.vocab_size
            ngrams.append(idx)
        
        # Truncate or pad to max_sequence_length
        if len(ngrams) > self.max_sequence_length:
            ngrams = ngrams[:self.max_sequence_length]
        elif len(ngrams) < self.max_sequence_length:
            ngrams = ngrams + [0] * (self.max_sequence_length - len(ngrams))
        
        return np.array(ngrams, dtype=np.int64)
    
    def extract_statistical_features(self, data: bytes) -> np.ndarray:
        """
        Extract statistical features for supplementary analysis.
        
        Returns:
            Array of statistical features (entropy, byte distribution, etc.)
        """
        if len(data) == 0:
            return np.zeros(20, dtype=np.float32)
        
        # Byte frequency distribution
        byte_counts = np.zeros(256, dtype=np.float32)
        for byte in data:
            byte_counts[byte] += 1
        byte_freq = byte_counts / len(data)
        
        # Entropy calculation
        entropy = -np.sum(byte_freq * np.log2(byte_freq + 1e-10))
        
        # Top byte frequencies
        top_bytes = np.sort(byte_counts)[-5:] / len(data)
        
        # Combine features
        features = np.array([
            entropy,
            np.std(byte_counts),
            np.max(byte_counts) / len(data),
            np.min(byte_counts) / len(data),
            np.mean(byte_freq[:32]),    # Low byte mean
            np.mean(byte_freq[32:128]), # ASCII mean
            np.mean(byte_freq[128:]),   # High byte mean
            np.sum(byte_freq > 0.01),  # Unique bytes above 1%
            np.sum(byte_freq > 0.001),  # Unique bytes above 0.1%
            np.sum(byte_freq == 0),     # Zero bytes
        ] + top_bytes.tolist(), dtype=np.float32)
        
        # Pad to fixed size
        if len(features) < 20:
            features = np.pad(features, (0, 20 - len(features)))
        
        return features[:20]


# ============== LSTM DETECTOR ==============

class LSTMMalwareDetector:
    """
    Main LSTM-based malware detection interface.
    
    Handles model loading, inference, and threshold management.
    """
    
    def __init__(
        self,
        model_path: str = "ai_model/malware_lstm.pt",
        vocab_size: int = 256,
        embedding_dim: int = 64,
        hidden_dim: int = 128,
        threshold: float = 0.7
    ):
        self.model_path = model_path
        self.threshold = threshold
        self.device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')
        
        self.extractor = ByteNGramExtractor()
        
        # Initialize model
        self.model = MalwareLSTM(
            vocab_size=vocab_size,
            embedding_dim=embedding_dim,
            hidden_dim=hidden_dim
        )
        
        self._load_model()
    
    def _load_model(self):
        """Load trained model from disk."""
        if os.path.exists(self.model_path):
            try:
                self.model.load_state_dict(torch.load(
                    self.model_path,
                    map_location=self.device
                ))
                self.model.eval()
                print(f"Loaded LSTM model from {self.model_path}")
            except Exception as e:
                print(f"Warning: Could not load model: {e}")
                print("Using untrained model - results may be unreliable")
        else:
            print(f"Model not found at {self.model_path}")
            print("Training required for accurate detection")
    
    def predict(self, file_path: str) -> Tuple[float, str, float]:
        """
        Predict if a file is malicious.
        
        Args:
            file_path: Path to file to analyze
        
        Returns:
            Tuple of (malware_probability, classification, confidence)
        """
        # Extract features
        features = self.extractor.extract_from_file(file_path)
        features_tensor = torch.tensor(features, dtype=torch.long).unsqueeze(0).to(self.device)
        
        # Run inference
        with torch.no_grad():
            probability = self.model(features_tensor).item()
        
        # Classify
        if probability >= self.threshold:
            classification = "MALICIOUS"
        elif probability >= self.threshold * 0.6:
            classification = "SUSPICIOUS"
        else:
            classification = "BENIGN"
        
        confidence = abs(probability - 0.5) * 2  # Normalize to 0-1
        
        return probability, classification, confidence
    
    def predict_batch(self, file_paths: List[str]) -> List[Dict]:
        """
        Predict on multiple files.
        
        Returns:
            List of prediction dictionaries
        """
        results = []
        for path in file_paths:
            prob, classification, confidence = self.predict(path)
            results.append({
                'file': path,
                'probability': prob,
                'classification': classification,
                'confidence': confidence
            })
        return results
    
    def set_threshold(self, threshold: float):
        """Adjust detection threshold."""
        self.threshold = max(0.1, min(0.99, threshold))


# ============== DATASET AND TRAINING ==============

class MalwareDataset(Dataset):
    """PyTorch Dataset for malware training."""
    
    def __init__(self, data_paths: List[str], labels: List[int], extractor: ByteNGramExtractor):
        self.data_paths = data_paths
        self.labels = labels
        self.extractor = extractor
    
    def __len__(self):
        return len(self.data_paths)
    
    def __getitem__(self, idx):
        features = self.extractor.extract_from_file(self.data_paths[idx])
        label = torch.tensor(self.labels[idx], dtype=torch.float32)
        return features, label


def create_sample_training_data(output_dir: str = "training_data/"):
    """
    Create synthetic training data structure.
    
    In production, replace with real malware/benign samples.
    """
    os.makedirs(output_dir, exist_ok=True)
    os.makedirs(os.path.join(output_dir, "malware"), exist_ok=True)
    os.makedirs(os.path.join(output_dir, "benign"), exist_ok=True)
    
    # Create README
    readme = """
# Training Data Directory

## Structure
- malware/ - Place malware samples here (positive class)
- benign/ - Place benign samples here (negative class)

## Sample Collection
For training, collect:
1. Malware samples from controlled environments
2. Benign software from official sources
3. Mix of file types (.exe, .dll, .pdf, .doc, etc.)

## Warning
Never collect or analyze real malware on production systems.
Always use isolated laboratory environments.
"""
    with open(os.path.join(output_dir, "README.txt"), 'w') as f:
        f.write(readme)
    
    print(f"Created training data structure at {output_dir}")


# ============== MODEL TRAINING ==============

def train_lstm_model(
    train_data_dir: str = "training_data/",
    model_save_path: str = "ai_model/malware_lstm.pt",
    epochs: int = 20,
    batch_size: int = 32,
    learning_rate: float = 0.001,
    validation_split: float = 0.2
):
    """
    Train the LSTM malware detection model.
    
    Args:
        train_data_dir: Directory containing malware/ and benign/ subdirs
        model_save_path: Where to save the trained model
        epochs: Number of training epochs
        batch_size: Training batch size
        learning_rate: Adam learning rate
        validation_split: Fraction of data for validation
    """
    print("Initializing LSTM training...")
    
    # Setup paths
    malware_dir = os.path.join(train_data_dir, "malware")
    benign_dir = os.path.join(train_data_dir, "benign")
    
    # Collect file paths and labels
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
    
    if not malware_files or not benign_files:
        print("Error: Training requires samples in both malware/ and benign/ directories")
        print(f"Found {len(malware_files)} malware, {len(benign_files)} benign files")
        return None
    
    print(f"Training data: {len(malware_files)} malware, {len(benign_files)} benign files")
    
    all_files = malware_files + benign_files
    all_labels = [1] * len(malware_files) + [0] * len(benign_files)
    
    # Split data
    split_idx = int(len(all_files) * (1 - validation_split))
    train_files, val_files = all_files[:split_idx], all_files[split_idx:]
    train_labels, val_labels = all_labels[:split_idx], all_labels[split_idx:]
    
    # Create datasets
    extractor = ByteNGramExtractor()
    train_dataset = MalwareDataset(train_files, train_labels, extractor)
    val_dataset = MalwareDataset(val_files, val_labels, extractor)
    
    train_loader = DataLoader(train_dataset, batch_size=batch_size, shuffle=True)
    val_loader = DataLoader(val_dataset, batch_size=batch_size)
    
    # Initialize model
    device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')
    model = MalwareLSTM().to(device)
    
    # Loss and optimizer
    criterion = nn.BCELoss()
    optimizer = torch.optim.Adam(model.parameters(), lr=learning_rate)
    
    # Training loop
    best_val_acc = 0.0
    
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
        
        with torch.no_grad():
            for features, labels in val_loader:
                features, labels = features.to(device), labels.to(device)
                outputs = model(features)
                predictions = (outputs >= 0.5).float()
                val_correct += (predictions == labels).sum().item()
                val_total += labels.size(0)
        
        train_acc = train_correct / train_total
        val_acc = val_correct / val_total
        
        if val_acc > best_val_acc:
            best_val_acc = val_acc
            torch.save(model.state_dict(), model_save_path)
        
        print(f"Epoch {epoch+1}/{epochs} - "
              f"Train Loss: {train_loss/len(train_loader):.4f} - "
              f"Train Acc: {train_acc:.4f} - "
              f"Val Acc: {val_acc:.4f}")
    
    print(f"\nTraining complete. Best validation accuracy: {best_val_acc:.4f}")
    print(f"Model saved to {model_save_path}")
    
    return model


if __name__ == "__main__":
    import argparse
    
    parser = argparse.ArgumentParser(description="LSTM Malware Detector")
    parser.add_argument("--mode", choices=["train", "extract"], default="extract")
    parser.add_argument("--data-dir", default="training_data/")
    parser.add_argument("--model-path", default="ai_model/malware_lstm.pt")
    parser.add_argument("--file", help="File to analyze")
    parser.add_argument("--epochs", type=int, default=20)
    
    args = parser.parse_args()
    
    if args.mode == "train":
        os.makedirs(os.path.dirname(args.model_path), exist_ok=True)
        train_lstm_model(
            train_data_dir=args.data_dir,
            model_save_path=args.model_path,
            epochs=args.epochs
        )
    elif args.mode == "extract" and args.file:
        extractor = ByteNGramExtractor()
        features = extractor.extract_from_file(args.file)
        print(f"Extracted features shape: {features.shape}")
        print(f"First 20 features: {features[:20]}")
