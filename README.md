# 🛡️ File Scanner Tool (ClamAV + VirusTotal) – GUI
A single‑file Python GUI app to scan files using **ClamAV (`clamscan`)** and the **VirusTotal API**. 
Useful for blue teams, SOC analysts, and malware triage.

---

## ✨ Features
- Local antivirus scan via **ClamAV** (no daemon/socket required).
- **VirusTotal**: SHA‑256 hash lookup; if unknown, uploads file for analysis.
- Non‑blocking **Tkinter GUI** with background thread.
- Works on **Windows / Linux / macOS** (where `clamscan` is available).

---

## 📦 Requirements
- Python **3.8+**
- Packages: `requests`  (Tkinter ships with most Python builds; on Debian/Ubuntu: `sudo apt install python3-tk`)
- **ClamAV** command‑line scanner (`clamscan`) available on PATH.

**Install Python deps**
```bash
pip install requests
```

---

## 🔧 Install ClamAV
**Windows**
- Option A (recommended for dev): use **WSL (Ubuntu)** and install ClamAV inside WSL.
- Option B: download ClamAV for Windows ZIP and make sure `clamscan.exe` is on PATH.

**Linux (Debian/Ubuntu)**
```bash
sudo apt update
sudo apt install clamav clamav-daemon -y
sudo freshclam
```

**macOS (Homebrew)**
```bash
brew install clamav
freshclam
```

---

## 🔑 VirusTotal API
1. Create a free account: https://www.virustotal.com/
2. Copy your **API key** from your profile.
3. Either paste it into the GUI field when prompted, **or** set an env var so the app auto-loads it:

Windows PowerShell:
```powershell
setx VT_API_KEY "your_api_key_here"
```

Linux/macOS:
```bash
export VT_API_KEY="your_api_key_here"
```

> ⚠️ Sensitive files: prefer *hash-only lookup*. Uploading a file to VT may share it with the community.

---

## 🚀 Run
Save the script (e.g., `scanner_gui.py`) and run:
```bash
python scanner_gui.py
```
- Click **Browse** to pick a file.
- Click **Scan** to run **ClamAV** and **VirusTotal**.
- Results appear in the output panel.

---

## 🧪 Notes & Troubleshooting
- **`clamscan` not found** → install ClamAV and ensure it’s on PATH (`which clamscan` / `where clamscan`).
- **VT rate limit** on free plans can cause HTTP `429` — wait and retry.
- The app does **not delete** files; it only scans (ClamAV uses `--remove=no`).

---

## 📁 Project Structure (single file)
```
scanner_gui.py     # GUI app
README.md          # (this file)
```

---

## 📝 License
MIT © 2025 Prince Chaudhary

## 👤 Author
- GitHub: https://github.com/prince-python
- LinkedIn: https://www.linkedin.com/in/prince-chaudhary-253b36350/
