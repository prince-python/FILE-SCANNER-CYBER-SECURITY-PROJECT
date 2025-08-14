import os
import sys
import threading
import hashlib
import subprocess
import requests
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext


import subprocess
import shutil
import platform

def scan_file_with_clamav(file_path):
    # Check if clamscan is available on Windows PATH
    if shutil.which("clamscan"):
        print("[INFO] Using Windows ClamAV...")
        command = ["clamscan", "--infected", "--remove=no", "--recursive", file_path]
    elif shutil.which("wsl"):
        print("[INFO] Windows ClamAV not found, using WSL ClamAV...")
        command = ["wsl", "clamscan", "--infected", "--remove=no", "--recursive", file_path]
    else:
        return "[ERROR] ClamAV not found. Install ClamAV on Windows or in WSL."

    try:
        result = subprocess.run(command, capture_output=True, text=True)
        return result.stdout
    except Exception as e:
        return f"[ERROR] Failed to run ClamAV: {e}"






APP_TITLE = "Malware Scanner (ClamAV + VirusTotal) by Prince"
VT_API_ENV = ""  # you can set env var instead of typing every time
api_key = ""
# ---------------- Utils ---------------- #
def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

def which(cmd: str) -> str | None:
    from shutil import which as _which
    return _which(cmd)

def run_clamscan(path: str) -> str:
    exe = which("clamscan")
    if not exe:
        return ("[ClamAV] 'clamscan' not found on PATH.\n"
                "→ Install ClamAV and ensure clamscan is available.\n"
                "→ On Windows, consider WSL or native ClamAV zip; on Linux: apt install clamav.\n")
    # no deletion, just scan
    cmd = [exe, "--infected", "--remove=no", "--recursive", path]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True)
        if p.returncode in (0,1):  # 0=clean, 1=infected
            return p.stdout
        return f"[ClamAV] Non-zero exit ({p.returncode}).\nSTDOUT:\n{p.stdout}\nSTDERR:\n{p.stderr}"
    except Exception as e:
        return f"[ClamAV] Error: {e!r}"

def vt_headers(api_key: str) -> dict:
    return {"x-apikey": api_key}

def vt_lookup_hash(api_key: str, sha256: str) -> tuple[bool, str]:
    """Return (found, message)"""
    url = f"https://www.virustotal.com/api/v3/files/{sha256}"
    try:
        r = requests.get(url, headers=vt_headers(api_key), timeout=30)
        if r.status_code == 200:
            data = r.json()
            attrs = data["data"]["attributes"]
            stats = attrs.get("last_analysis_stats", {})
            verdict = (f"[VirusTotal] Hash found.\n"
                       f"Malicious: {stats.get('malicious',0)}, "
                       f"Suspicious: {stats.get('suspicious',0)}, "
                       f"Undetected: {stats.get('undetected',0)}\n"
                       f"Reputation: {attrs.get('reputation', 'n/a')}\n")
            return True, verdict
        elif r.status_code == 404:
            return False, "[VirusTotal] Hash not found. Will upload."
        else:
            return False, f"[VirusTotal] Lookup error {r.status_code}: {r.text[:400]}"
    except Exception as e:
        return False, f"[VirusTotal] Lookup exception: {e!r}"

def vt_upload_file(api_key: str, path: str) -> str:
    url = "https://www.virustotal.com/api/v3/files"
    try:
        with open(path, "rb") as f:
            files = {"file": (os.path.basename(path), f)}
            r = requests.post(url, headers=vt_headers(api_key), files=files, timeout=120)
        if r.status_code in (200, 202):
            return ("[VirusTotal] File uploaded for analysis.\n"
                    "VT may need a minute to aggregate multi-AV results. "
                    "Re-scan by hash in a bit to see final stats.")
        return f"[VirusTotal] Upload error {r.status_code}: {r.text[:400]}"
    except Exception as e:
        return f"[VirusTotal] Upload exception: {e!r}"

# ---------------- GUI ---------------- #
class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(APP_TITLE)
        self.geometry("900x600")
        self.minsize(800, 520)

        # File chooser row
        top = tk.Frame(self)
        top.pack(fill="x", padx=12, pady=(12,6))

        tk.Label(top, text="Selected file:").pack(side="left")
        self.file_var = tk.StringVar(value="")
        self.file_entry = tk.Entry(top, textvariable=self.file_var)
        self.file_entry.pack(side="left", fill="x", expand=True, padx=6)
        tk.Button(top, text="Browse", command=self.choose_file).pack(side="left")

        # API Key row
        apirow = tk.Frame(self)
        apirow.pack(fill="x", padx=12, pady=6)
        tk.Label(apirow, text="VirusTotal API Key:").pack(side="left")
        self.api_var = tk.StringVar(value=os.getenv(VT_API_ENV, ""))
        self.api_entry = tk.Entry(apirow, textvariable=self.api_var, show="•")
        self.api_entry.pack(side="left", fill="x", expand=True, padx=6)
        tk.Button(apirow, text="Show/Hide", command=self.toggle_api_visibility).pack(side="left", padx=2)
        tk.Button(apirow, text="Use ENV", command=self.load_env_key).pack(side="left")

        # Action buttons
        btns = tk.Frame(self)
        btns.pack(fill="x", padx=12, pady=6)
        tk.Button(btns, text="Scan (ClamAV + VT)", command=self.start_scan).pack(side="left")
        tk.Button(btns, text="Clear Output", command=self.clear_output).pack(side="left", padx=6)

        # Output box
        self.out = scrolledtext.ScrolledText(self, wrap="word")
        self.out.pack(fill="both", expand=True, padx=12, pady=(6,12))
        self.log("Ready.\n")

    # GUI helpers
    def log(self, msg: str):
        self.out.insert("end", msg + ("\n" if not msg.endswith("\n") else ""))
        self.out.see("end")
        self.update_idletasks()

    def clear_output(self):
        self.out.delete("1.0", "end")

    def choose_file(self):
        path = filedialog.askopenfilename()
        if path:
            self.file_var.set(path)

    def toggle_api_visibility(self):
        if self.api_entry.cget("show") == "•":
            self.api_entry.config(show="")
        else:
            self.api_entry.config(show="•")

    def load_env_key(self):
        val = os.getenv(VT_API_ENV, "")
        if not val:
            messagebox.showwarning("ENV", f"No {VT_API_ENV} found in environment.")
        self.api_var.set(val)

    # Scan workflow
    def start_scan(self):
        path = self.file_var.get().strip()
        if not path or not os.path.isfile(path):
            messagebox.showerror("No file", "Please choose a valid file.")
            return
        api_key = self.api_var.get().strip()
        if not api_key:
            if not messagebox.askyesno("VirusTotal",
                "No API key provided. Continue with ClamAV only?"):
                return

        t = threading.Thread(target=self.scan_work, args=(path, api_key), daemon=True)
        t.start()

    def scan_work(self, path: str, api_key: str):
        try:
            self.log(f"== Scanning: {path}")
            # 1) ClamAV
            self.log("-- Running ClamAV (clamscan)...")
            clam = run_clamscan(path)
            self.log(clam.strip() or "[ClamAV] No output")

            # 2) VirusTotal (optional)
            if api_key:
                self.log("-- VirusTotal: computing SHA-256...")
                h = sha256_file(path)
                self.log(f"SHA-256: {h}")
                found, msg = vt_lookup_hash(api_key, h)
                self.log(msg)
                if not found:
                    self.log("-- Uploading to VirusTotal...")
                    up = vt_upload_file(api_key, path)
                    self.log(up)

            self.log("== Done.\n")
        except Exception as e:
            self.log(f"[ERROR] {e!r}")
            messagebox.showerror("Error", repr(e))

def main():
    # nicer TLS for requests on some old systems
    try:
        requests.packages.urllib3.util.ssl_.DEFAULT_CIPHERS += "HIGH:!DH:!aNULL"
    except Exception:
        pass
    app = App()
    app.mainloop()

if __name__ == "__main__":
    main()
