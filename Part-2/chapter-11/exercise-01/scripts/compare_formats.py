#!/usr/bin/env python3
"""
Exercise 1, Task 3: Compare security of different model formats
Demonstrates why safetensors is safer than pickle-based formats
"""

import subprocess
import sys
import json
from pathlib import Path

OUTPUT_DIR = Path("./format_comparison")


def print_header(text):
    print("\n" + "=" * 60)
    print(f"  {text}")
    print("=" * 60)


def print_section(text):
    print(f"\n--- {text} ---\n")


def check_dependencies():
    """Check required packages"""
    missing = []
    
    try:
        import numpy as np
    except ImportError:
        missing.append("numpy")
    
    try:
        import torch
    except ImportError:
        missing.append("torch")
    
    try:
        from safetensors.numpy import save_file, load_file
    except ImportError:
        missing.append("safetensors")
    
    if missing:
        print("❌ Missing dependencies. Install with:")
        print(f"   pip install {' '.join(missing)}")
        sys.exit(1)
    
    print("✅ All dependencies available")


def create_sample_weights():
    """Create sample model weights (just tensors, no malicious code)"""
    import numpy as np
    
    print_section("Creating Sample Model Weights")
    
    # Simulate a simple model's weights
    weights = {
        "layer1.weight": np.random.randn(768, 768).astype(np.float32),
        "layer1.bias": np.random.randn(768).astype(np.float32),
        "layer2.weight": np.random.randn(768, 768).astype(np.float32),
        "layer2.bias": np.random.randn(768).astype(np.float32),
        "output.weight": np.random.randn(2, 768).astype(np.float32),
        "output.bias": np.random.randn(2).astype(np.float32),
    }
    
    total_params = sum(w.size for w in weights.values())
    print(f"Created sample weights: {total_params:,} parameters")
    print(f"Layers: {list(weights.keys())}")
    
    return weights


def save_in_formats(weights):
    """Save the same weights in different formats"""
    import numpy as np
    import torch
    import pickle
    from safetensors.numpy import save_file
    
    print_section("Saving in Different Formats")
    
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    files = {}
    
    # 1. NumPy pickle format (.pkl)
    pkl_path = OUTPUT_DIR / "model_numpy.pkl"
    with open(pkl_path, "wb") as f:
        pickle.dump(weights, f)
    files["numpy_pickle"] = pkl_path
    print(f"📁 NumPy pickle:   {pkl_path.name} ({pkl_path.stat().st_size:,} bytes)")
    
    # 2. PyTorch format (.pt) - also uses pickle internally!
    pt_path = OUTPUT_DIR / "model_pytorch.pt"
    torch_weights = {k: torch.from_numpy(v) for k, v in weights.items()}
    torch.save(torch_weights, pt_path)
    files["pytorch"] = pt_path
    print(f"📁 PyTorch (.pt):  {pt_path.name} ({pt_path.stat().st_size:,} bytes)")
    
    # 3. Safetensors format (.safetensors)
    st_path = OUTPUT_DIR / "model.safetensors"
    save_file(weights, str(st_path))
    files["safetensors"] = st_path
    print(f"📁 Safetensors:    {st_path.name} ({st_path.stat().st_size:,} bytes)")
    
    return files


def scan_all_formats(files):
    """Scan each format with ModelScan"""
    print_section("Scanning Each Format with ModelScan")
    
    results = {}
    
    for format_name, filepath in files.items():
        print(f"\n🔍 Scanning {format_name}: {filepath.name}")
        print("-" * 40)
        
        result = subprocess.run(
            ["modelscan", "--path", str(filepath)],
            capture_output=True,
            text=True
        )
        
        # Parse results
        output = result.stdout + result.stderr
        print(output)
        
        # Determine status
        if "No issues found" in output or result.returncode == 0:
            status = "CLEAN"
        elif "CRITICAL" in output:
            status = "CRITICAL"
        elif "HIGH" in output:
            status = "HIGH"
        elif "MEDIUM" in output:
            status = "MEDIUM"
        else:
            status = "UNKNOWN"
        
        results[format_name] = {
            "path": filepath,
            "status": status,
            "size": filepath.stat().st_size,
            "exit_code": result.returncode
        }
    
    return results


def display_comparison(results):
    """Show comparison table"""
    print_section("Format Comparison Results")
    
    print("┌────────────────┬──────────────┬─────────────┬──────────────────────┐")
    print("│ Format         │ Size (bytes) │ Scan Result │ Code Execution Risk  │")
    print("├────────────────┼──────────────┼─────────────┼──────────────────────┤")
    
    risk_levels = {
        "numpy_pickle": "HIGH - Can contain any Python object",
        "pytorch": "HIGH - Uses pickle internally",
        "safetensors": "NONE - Only stores tensor data",
    }
    
    for format_name, data in results.items():
        status_icon = "✅" if data["status"] == "CLEAN" else "⚠️"
        print(f"│ {format_name:<14} │ {data['size']:>12,} │ {status_icon} {data['status']:<8} │ {risk_levels[format_name]:<20} │")
    
    print("└────────────────┴──────────────┴─────────────┴──────────────────────┘")


def explain_format_differences():
    """Detailed explanation of format security"""
    print_section("Understanding Format Security")
    
    print("""
🔴 PICKLE-BASED FORMATS (numpy .pkl, pytorch .pt, .pth, .bin)

How they work:
• Serialize arbitrary Python objects to bytes
• Can store functions, classes, code objects
• Use __reduce__() to define reconstruction logic
• Execute arbitrary code during deserialization

Why they're dangerous:
• Attackers embed malicious __reduce__() methods
• Code runs BEFORE you can inspect what was loaded
• No sandboxing - full access to system
• PyTorch's torch.load() uses pickle internally!

Real attacks:
• JFrog found 100+ malicious models on Hugging Face
• Mostly credential stealers and backdoors
• Some cryptominers hijacking GPU resources


🟢 SAFETENSORS FORMAT (.safetensors)

How it works:
• Purpose-built for ML model storage
• Can ONLY store tensor data (multidimensional arrays)
• Fixed binary format with no code execution
• Memory-mapped for fast loading

Why it's secure:
• Physically cannot contain Python objects
• No __reduce__() or deserialization hooks
• Loading is just reading numbers from disk
• Zero code execution during load

The chapter recommends:
"Organizations should prefer models distributed in safetensors format
over pickle-based serialization to eliminate deserialization attacks
entirely."


📊 PERFORMANCE COMPARISON

Safetensors is not just safer - it's often faster too:
• Memory-mapped loading (no full copy needed)
• Lazy loading of specific tensors
• Smaller file sizes in some cases
• Faster save/load operations

There's no security/performance tradeoff here - safetensors wins both!
""")


def show_recommendations():
    """Practical recommendations"""
    print_section("Recommendations for Your Pipeline")
    
    print("""
✅ DO:
   • Always prefer safetensors format when available
   • Scan ALL models regardless of format
   • Convert pickle models to safetensors before deployment
   • Reject models that only offer pickle format (if alternatives exist)

❌ DON'T:
   • Load pickle files from untrusted sources
   • Assume torch.load() is safe (it uses pickle!)
   • Skip scanning because "it's from a reputable source"
   • Use .pt/.pth files in production if safetensors available


🔄 CONVERTING PICKLE TO SAFETENSORS:

If you MUST use a pickle-based model, convert it:

```python
import torch
from safetensors.torch import save_file

# Load in sandboxed environment first!
model = torch.load("model.pt")  

# Extract state dict
state_dict = model.state_dict() if hasattr(model, 'state_dict') else model

# Save as safetensors
save_file(state_dict, "model.safetensors")
```

⚠️ Only do this AFTER scanning and in an isolated environment!
""")


def main():
    print_header("FORMAT SECURITY COMPARISON")
    print("\nComparing pickle formats vs safetensors for model storage")
    
    check_dependencies()
    weights = create_sample_weights()
    files = save_in_formats(weights)
    results = scan_all_formats(files)
    display_comparison(results)
    explain_format_differences()
    show_recommendations()
    
    print_header("TASK 3 COMPLETE")
    print("\n→ Key takeaway: Use safetensors. It's safer AND faster.")
    print("→ Next: Run model_intake_checklist.py to build your vetting process")
    print("\n" + "=" * 60 + "\n")


if __name__ == "__main__":
    main()
