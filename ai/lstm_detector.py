"""
LSTM-based Malware Detection using EMBER feature vectors.
Matches trained model architecture: fc_embed(692->128) -> BiLSTM(128,2) -> fc_out(256->1)
"""

import os
import json
import numpy as np
import torch
import torch.nn as nn
from typing import Tuple, List, Dict

FEATURE_DIM = 692


def _f(v):
    return float(v) if isinstance(v, (int, float)) else 0.0


class EmberLSTM(nn.Module):
    def __init__(self, input_dim=692, hidden_dim=128, num_layers=2, dropout=0.3):
        super().__init__()
        self.fc_embed = nn.Linear(input_dim, hidden_dim)
        self.lstm = nn.LSTM(
            input_size=hidden_dim,
            hidden_size=hidden_dim,
            num_layers=num_layers,
            batch_first=True,
            dropout=dropout if num_layers > 1 else 0,
            bidirectional=True
        )
        self.dropout = nn.Dropout(dropout)
        self.fc_out = nn.Linear(hidden_dim * 2, 1)
        self.relu = nn.ReLU()
        self.sigmoid = nn.Sigmoid()

    def forward(self, x):
        embedded = self.relu(self.fc_embed(x))
        embedded = self.dropout(embedded)
        embedded = embedded.unsqueeze(1)
        lstm_out, (hidden, _) = self.lstm(embedded)
        last_hidden = torch.cat((hidden[-2], hidden[-1]), dim=1)
        last_hidden = self.dropout(last_hidden)
        out = self.fc_out(last_hidden)
        return self.sigmoid(out).squeeze()


def _count_dangerous_imports(imp_dict):
    count = 0
    if isinstance(imp_dict, dict):
        for dll_name, funcs in imp_dict.items():
            if isinstance(funcs, list):
                for f in funcs:
                    s = str(f)
                    if any(kw in s for kw in ["CreateRemoteThread", "VirtualAlloc", "WinExec", "Crypt", "EncodePointer", "ShellExecute"]):
                        count += 1
    return count


def flatten_features(obj: dict) -> np.ndarray:
    vec = []
    
    g = obj.get("general", {})
    for f in ["size", "vsize", "has_debug", "exports", "imports",
               "has_relocations", "has_resources", "has_signature", "has_tls", "symbols"]:
        vec.append(_f(g.get(f, 0)))
    
    hist = obj.get("histogram", [])
    vec.extend([_f(x) for x in hist[:256]])
    while len(vec) < 266:
        vec.append(0.0)
    
    byteent = obj.get("byteentropy", [])
    vec.extend([_f(x) for x in byteent[:256]])
    while len(vec) < 522:
        vec.append(0.0)
    
    s = obj.get("strings", {})
    if isinstance(s, dict):
        vec.extend([
            _f(s.get("numstrings", 0)),
            _f(s.get("avlength", 0)),
            _f(s.get("printables", 0)),
            _f(s.get("entropy", 0)),
            _f(s.get("paths", 0)) if isinstance(s.get("paths"), (int, float)) else 0.0,
            _f(s.get("urls", 0)) if isinstance(s.get("urls"), (int, float)) else 0.0,
            _f(s.get("registry", 0)) if isinstance(s.get("registry"), (int, float)) else 0.0,
            _f(s.get("MZ", 0)) if isinstance(s.get("MZ"), (int, float)) else 0.0,
        ])
        dist = s.get("printabledist", [])
        if isinstance(dist, list):
            for d in dist[:42]:
                vec.append(_f(d) if isinstance(d, (int, float)) else 0.0)
        while len(vec) < 572:
            vec.append(0.0)
    else:
        while len(vec) < 572:
            vec.append(0.0)
    
    h = obj.get("header", {})
    coff = h.get("coff", {})
    opt = h.get("optional", {})
    
    dll_chars = opt.get("dll_characteristics", []) if isinstance(opt.get("dll_characteristics"), list) else []
    vec.extend([
        _f(coff.get("timestamp", 0)),
        1.0 if coff.get("machine") else 0.0,
        len(coff.get("characteristics", [])) if isinstance(coff.get("characteristics"), list) else 0.0,
        1.0 if opt.get("subsystem") == "WINDOWS_GUI" else 0.0,
        1.0 if opt.get("subsystem") == "WINDOWS_CUI" else 0.0,
        1.0 if "DYNAMIC_BASE" in dll_chars else 0.0,
        1.0 if "NX_COMPAT" in dll_chars else 0.0,
        1.0 if opt.get("magic") == "PE32" else 0.0,
        1.0 if opt.get("magic") == "PE64" else 0.0,
        _f(opt.get("major_linker_version", 0)),
        _f(opt.get("minor_linker_version", 0)),
        _f(opt.get("sizeof_code", 0)),
        _f(opt.get("sizeof_headers", 0)),
        _f(opt.get("sizeof_heap_commit", 0)),
        _f(opt.get("sizeof_heap", 0)),
        _f(opt.get("sizeof_stack", 0)),
        _f(opt.get("sizeof_stack_commit", 0)),
        _f(opt.get("major_subsystem_version", 0)),
        _f(opt.get("minor_subsystem_version", 0)),
    ])
    while len(vec) < 592:
        vec.append(0.0)
    
    sections = obj.get("section", {}).get("sections", [])
    total_entropy = sum(_f(s.get("entropy", 0)) for s in sections)
    max_entropy = max([_f(s.get("entropy", 0)) for s in sections] or [0.0])
    total_props = sum(len(s.get("props", []) or []) for s in sections)
    vec.extend([
        float(len(sections)),
        sum(_f(s.get("size", 0)) for s in sections),
        sum(_f(s.get("vsize", 0)) for s in sections),
        total_entropy,
        max_entropy,
        float(total_props),
    ])
    
    for si, sec in enumerate(sections[:8]):
        vec.extend([
            _f(sec.get("size", 0)),
            _f(sec.get("vsize", 0)),
            _f(sec.get("entropy", 0)),
            float(len(sec.get("props", []) or [])),
        ])
    while len(vec) < 642:
        vec.append(0.0)
    
    imp = obj.get("imports", {})
    if isinstance(imp, dict):
        vec.append(float(len(imp)))
        total_funcs = sum(len(v) for v in imp.values() if isinstance(v, list))
        vec.append(float(total_funcs))
        vec.append(float(_count_dangerous_imports(imp)))
        dlls = sorted(imp.keys())
        for dll_name in dlls[:10]:
            funcs = imp.get(dll_name, [])
            vec.append(float(len(funcs) if isinstance(funcs, list) else 0))
        while len(vec) < 653:
            vec.append(0.0)
    else:
        while len(vec) < 653:
            vec.append(0.0)
    
    dd = obj.get("datadirectories", [])
    if isinstance(dd, list):
        for entry in dd[:15]:
            if isinstance(entry, dict):
                vec.append(_f(entry.get("size", 0)))
            else:
                vec.append(0.0)
        while len(vec) < 668:
            vec.append(0.0)
    else:
        while len(vec) < 668:
            vec.append(0.0)
    
    while len(vec) < FEATURE_DIM:
        vec.append(0.0)
    
    return np.array(vec[:FEATURE_DIM], dtype=np.float32)


class LSTMMalwareDetector:
    def __init__(self, model_path: str = "ai_model/malware_lstm.pt", threshold: float = 0.7):
        self.model_path = model_path
        self.threshold = threshold
        self.device = torch.device('cpu')
        self.model = EmberLSTM(input_dim=FEATURE_DIM, hidden_dim=128, num_layers=2)
        self.model_loaded = False
        self._load_model()

    def _load_model(self):
        if os.path.exists(self.model_path):
            try:
                # Never unpickle arbitrary Python objects from a model file.
                checkpoint = torch.load(
                    self.model_path,
                    map_location=self.device,
                    weights_only=True
                )
                if isinstance(checkpoint, dict) and "model_state" in checkpoint:
                    state_dict = checkpoint["model_state"]
                    val_acc = checkpoint.get("val_acc", "unknown")
                else:
                    # train_lstm.py writes a plain state_dict.
                    state_dict = checkpoint
                    val_acc = "not recorded"

                if not isinstance(state_dict, dict) or not state_dict:
                    raise ValueError("Checkpoint does not contain a valid state_dict")
                if not all(torch.is_tensor(value) for value in state_dict.values()):
                    raise ValueError("Checkpoint contains non-tensor state values")

                self.model.load_state_dict(state_dict, strict=True)
                self.model.eval()
                self.model_loaded = True
                print(f"[LSTM] Loaded model (val_acc: {val_acc})")
            except Exception as e:
                print(f"[LSTM] Load warning: {e}")
        else:
            print(f"[LSTM] Model not found at {self.model_path}")

    def predict_from_json(self, ember_json: dict) -> Tuple[float, str, float]:
        if not self.model_loaded:
            return 0.5, "UNKNOWN", 0.0
        vec = flatten_features(ember_json)
        tensor = torch.tensor(vec, dtype=torch.float32).unsqueeze(0)
        with torch.no_grad():
            prob = self.model(tensor).item()
        
        if prob >= self.threshold:
            classification = "MALICIOUS"
        elif prob >= self.threshold * 0.6:
            classification = "SUSPICIOUS"
        else:
            classification = "BENIGN"
        
        confidence = abs(prob - 0.5) * 2
        return prob, classification, confidence

    def predict(self, file_path: str) -> Tuple[float, str, float]:
        return 0.5, "UNKNOWN", 0.0

    def predict_batch(self, file_paths: List[str]) -> List[Dict]:
        return [{'file': p, 'probability': 0.5, 'classification': 'UNKNOWN', 'confidence': 0.0} for p in file_paths]

    def set_threshold(self, threshold: float):
        self.threshold = max(0.1, min(0.99, threshold))


if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1:
        with open(sys.argv[1]) as f:
            obj = json.loads(f.readline())
        det = LSTMMalwareDetector()
        prob, cls, conf = det.predict_from_json(obj)
        print(f"Probability: {prob:.4f} | Class: {cls} | Confidence: {conf:.4f}")