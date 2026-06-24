#!/usr/bin/env python3
"""
Chapter 17, Exercise 2: Create Test Model Files

This script creates test model files for scanning demonstration:
- A suspicious pickle file (with detectable but harmless patterns)
- A clean safetensors file for comparison
"""

import pickle
import json
import struct
import os

def print_header(text):
    """Print a formatted header."""
    print("\n" + "=" * 60)
    print(f"  {text}")
    print("=" * 60)

def create_suspicious_pickle():
    """
    Create a pickle file with patterns that scanners should detect.
    This is SAFE - it contains no actual malicious code, just patterns
    that resemble what attackers use.
    """
    print("\n🔧 Creating suspicious_model.pkl...")
    
    # Create a dictionary that looks like model weights
    # but contains strings that pattern-match dangerous operations
    suspicious_data = {
        "model_type": "security_classifier",
        "version": "1.0.0",
        "architecture": "transformer",
        # These are just strings - NOT executable code
        # But scanners look for these patterns in pickle files
        "metadata": {
            "author": "unknown",
            "source": "unverified",
            # Suspicious strings that scanners flag
            "debug_commands": [
                "os.system",  # Pattern scanners look for
                "subprocess.call",  # Another suspicious pattern
                "eval(",  # Pattern that suggests code execution
                "__reduce__",  # The mechanism used for attacks
            ],
            "warning": "This file contains suspicious patterns for scanner testing"
        },
        # Simulated model weights (just random-ish data)
        "weights": {
            "layer1": [0.1, 0.2, 0.3, 0.4] * 100,
            "layer2": [0.5, 0.6, 0.7, 0.8] * 100,
            "layer3": [0.9, 1.0, 1.1, 1.2] * 100,
        }
    }
    
    # Save as pickle
    with open("suspicious_model.pkl", "wb") as f:
        pickle.dump(suspicious_data, f)
    
    size = os.path.getsize("suspicious_model.pkl")
    print(f"   ✅ Created: suspicious_model.pkl ({size} bytes)")
    print("   ⚠️  Contains patterns that should trigger scanner warnings")
    print("   ℹ️  File is SAFE - patterns are just strings, not executable")

def create_clean_safetensors():
    """
    Create a safetensors file for comparison.
    Safetensors format cannot contain executable code.
    """
    print("\n🔧 Creating clean_model.safetensors...")
    
    try:
        # Try using the safetensors library if available
        from safetensors.numpy import save_file
        import numpy as np
        
        tensors = {
            "layer1.weight": np.random.randn(64, 128).astype(np.float32),
            "layer1.bias": np.random.randn(64).astype(np.float32),
            "layer2.weight": np.random.randn(32, 64).astype(np.float32),
            "layer2.bias": np.random.randn(32).astype(np.float32),
        }
        
        save_file(tensors, "clean_model.safetensors")
        size = os.path.getsize("clean_model.safetensors")
        print(f"   ✅ Created: clean_model.safetensors ({size} bytes)")
        print("   🔒 Safetensors format - cannot contain executable code")
        
    except ImportError:
        # Create a minimal safetensors file manually
        print("   ℹ️  safetensors library not found, creating minimal example...")
        create_minimal_safetensors()

def create_minimal_safetensors():
    """
    Create a minimal valid safetensors file without the library.
    This demonstrates the format structure.
    """
    import struct
    
    # Safetensors format:
    # 8 bytes: header size (little-endian uint64)
    # N bytes: JSON header
    # Rest: tensor data
    
    # Create a tiny tensor (4 float32 values = 16 bytes)
    tensor_data = struct.pack('<4f', 0.1, 0.2, 0.3, 0.4)
    
    # Header describing the tensor
    header = {
        "__metadata__": {"format": "pt", "model": "demo"},
        "weight": {
            "dtype": "F32",
            "shape": [4],
            "data_offsets": [0, 16]
        }
    }
    
    header_json = json.dumps(header).encode('utf-8')
    header_size = len(header_json)
    
    # Write the file
    with open("clean_model.safetensors", "wb") as f:
        f.write(struct.pack('<Q', header_size))  # 8-byte header size
        f.write(header_json)  # JSON header
        f.write(tensor_data)  # Raw tensor bytes
    
    size = os.path.getsize("clean_model.safetensors")
    print(f"   ✅ Created: clean_model.safetensors ({size} bytes)")
    print("   🔒 Safetensors format - cannot contain executable code")

def create_comparison_info():
    """Create a text file explaining the differences."""
    info = """
================================================================================
                    MODEL FILE COMPARISON - Chapter 17
================================================================================

FILE: suspicious_model.pkl (Pickle format)
─────────────────────────────────────────
Format: Python pickle serialization
Risk Level: ⚠️ HIGH
Can Execute Code: YES - during deserialization

What's inside:
- Python bytecode instructions
- Object reconstruction commands
- Can contain __reduce__ methods that execute arbitrary code
- Loading with pickle.load() or torch.load() RUNS these instructions

Why it exists:
- Pickle was created for general Python object serialization
- PyTorch adopted it before security was a major concern
- Easy to use: torch.save(model, 'file.pt')


FILE: clean_model.safetensors (Safetensors format)  
─────────────────────────────────────────────────
Format: Safetensors (Hugging Face)
Risk Level: 🟢 LOW
Can Execute Code: NO - by design

What's inside:
- JSON header with tensor metadata (names, shapes, dtypes)
- Raw binary tensor data
- NO executable instructions of any kind

Why it's safe:
- Format was designed specifically to prevent code execution
- Parser only reads data, never executes anything
- Even a maliciously crafted file can't run code


CONVERSION WARNING
─────────────────
Converting pickle → safetensors requires LOADING the pickle first:

    # ⚠️ DANGER: This line executes any code in the pickle
    state_dict = torch.load('suspicious.pkl')  
    
    # This line is safe
    save_file(state_dict, 'converted.safetensors')

Always convert in isolated environments:
- No network access
- No credentials or secrets
- Disposable environment (container/VM)
- Assume environment is compromised after conversion

================================================================================
"""
    
    with open("model_comparison.txt", "w") as f:
        f.write(info)
    
    print("\n📄 Created: model_comparison.txt (format explanation)")

def main():
    print_header("CREATING TEST MODEL FILES")
    print("""
This script creates model files for scanner demonstration:
  • suspicious_model.pkl - Contains patterns scanners should detect
  • clean_model.safetensors - Safe format for comparison

Both files are SAFE for this exercise - no actual malicious code.
""")
    
    create_suspicious_pickle()
    create_clean_safetensors()
    create_comparison_info()
    
    print_header("FILES CREATED")
    print("""
📁 Created files:
   ├── suspicious_model.pkl      (pickle format - triggers warnings)
   ├── clean_model.safetensors   (safe format - no warnings)
   └── model_comparison.txt      (explanation document)

Next steps:
  1. Run: python scan_model.py
     (or: modelscan scan suspicious_model.pkl)
  
  2. Observe that pickle file triggers warnings
  
  3. Compare with safetensors scan results

💡 Key insight: The suspicious patterns are just strings, but in a
   real attack, similar patterns would be executable Python code
   that runs the moment you call torch.load() or pickle.load().
""")

if __name__ == "__main__":
    main()
