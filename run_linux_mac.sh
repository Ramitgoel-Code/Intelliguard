#!/bin/bash

echo ""
echo " ================================================"
echo "  IntelliGuard - AI Powered IDS - Setup"
echo " ================================================"
echo ""

# Check Python
if ! command -v python3 &> /dev/null; then
    echo "[ERROR] Python3 not found. Install it with:"
    echo "  Ubuntu/Debian: sudo apt install python3 python3-pip python3-venv"
    echo "  macOS:         brew install python3"
    exit 1
fi

echo "[+] Python3 found: $(python3 --version)"

# Create venv if not exists
if [ ! -d "venv" ]; then
    echo "[*] Creating virtual environment..."
    python3 -m venv venv
fi

# Activate
source venv/bin/activate

# Upgrade pip
echo "[*] Upgrading pip..."
pip install --upgrade pip --quiet

# Install deps
echo "[*] Installing dependencies (this may take a minute)..."
pip install -r requirements.txt --quiet

if [ $? -ne 0 ]; then
    echo "[ERROR] Failed to install dependencies."
    exit 1
fi

echo "[+] All dependencies installed!"
echo ""
echo " ================================================"
echo "  Starting IntelliGuard..."
echo "  Open browser at: http://127.0.0.1:5000"
echo " ================================================"
echo ""

python3 app.py
