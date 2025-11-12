import tkinter as tk
from tkinter import scrolledtext, messagebox, filedialog
from tkinter.ttk import Progressbar
import requests
from bs4 import BeautifulSoup

# Vulnerability Test Functions
def test_sql_injection(url):
    payload = "' OR '1'='1"
    try:
        response = requests.get(f"{url}?id={payload}", timeout=5)
        if "syntax error" in response.text or "sql" in response.text.lower():
            return "[!] SQL Injection vulnerability detected."
    except requests.RequestException:
        return "[!] Error testing SQL Injection."
    return "[-] No SQL Injection vulnerability found."

def test_xss(url):
    payload = "<script>alert('XSS')</script>"
    try:
        response = requests.get(f"{url}?q={payload}", timeout=5)
        if payload in response.text:
            return "[!] XSS vulnerability detected."
    except requests.RequestException:
        return "[!] Error testing XSS."
    return "[-] No XSS vulnerability found."

def test_csrf(url):
    try:
        response = requests.get(url, timeout=5)
        if "csrf" not in response.text.lower():
            return "[!] CSRF Protection missing."
    except requests.RequestException:
        return "[!] Error testing CSRF Protection."
    return "[+] CSRF Protection detected."

def test_broken_authentication(url):
    try:
        response = requests.post(url, data={"username": "test", "password": "wrong"}, timeout=5)
        if "invalid" not in response.text.lower() and response.status_code == 200:
            return "[!] Broken Authentication detected."
    except requests.RequestException:
        return "[!] Error testing Broken Authentication."
    return "[-] No Broken Authentication vulnerability found."

def test_security_headers(url):
    try:
        response = requests.get(url, timeout=5)
        missing_headers = []
        if "X-Content-Type-Options" not in response.headers:
            missing_headers.append("X-Content-Type-Options")
        if "Content-Security-Policy" not in response.headers:
            missing_headers.append("Content-Security-Policy")
        if "Strict-Transport-Security" not in response.headers:
            missing_headers.append("Strict-Transport-Security")
        if missing_headers:
            return f"[!] Missing Security Headers: {', '.join(missing_headers)}."
    except requests.RequestException:
        return "[!] Error testing Security Headers."
    return "[+] All essential security headers present."

def test_sensitive_data_exposure(url):
    try:
        response = requests.get(url, timeout=5)
        sensitive_keywords = ["password", "API_KEY", "secret", "token"]
        for keyword in sensitive_keywords:
            if keyword in response.text:
                return f"[!] Sensitive data ({keyword}) exposure detected."
    except requests.RequestException:
        return "[!] Error testing for Sensitive Data Exposure."
    return "[-] No sensitive data exposure found."

# GUI Functions
def run_scanner():
    url = url_entry.get().strip()
    if not url.startswith("http"):
        messagebox.showerror("Error", "Please enter a valid URL (starting with http or https).")
        return

    results_box.delete(1.0, tk.END)
    results_box.insert(tk.END, f"Scanning {url}...\n\n")
    progress_bar['value'] = 0
    root.update()

    # Vulnerability tests
    tests = [
        test_sql_injection,
        test_xss,
        test_csrf,
        test_broken_authentication,
        test_security_headers,
        test_sensitive_data_exposure,
    ]
    for i, test in enumerate(tests):
        try:
            result = test(url)
            results_box.insert(tk.END, result + "\n")
        except Exception as e:
            results_box.insert(tk.END, f"[!] Error running test: {e}\n")
        progress_bar['value'] += (100 / len(tests))
        root.update()

    results_box.insert(tk.END, "\nScanning completed.\n")
    messagebox.showinfo("Scan Complete", "Vulnerability scanning completed.")

def save_results():
    results = results_box.get(1.0, tk.END).strip()
    if not results:
        messagebox.showwarning("No Results", "No results to save.")
        return

    file_path = filedialog.asksaveasfilename(
        defaultextension=".txt",
        filetypes=[("Text files", ".txt"), ("All files", ".*")]
    )
    if file_path:
        with open(file_path, "w") as file:
            file.write(results)
        messagebox.showinfo("Saved", f"Results saved to {file_path}.")

def clear_results():
    results_box.delete(1.0, tk.END)

# GUI Setup
root = tk.Tk()
root.title("Advanced Website Vulnerability Scanner")
root.geometry("800x600")

# URL Input Frame
input_frame = tk.Frame(root, pady=10)
input_frame.pack(fill=tk.X)

url_label = tk.Label(input_frame, text="Enter URL:", font=("Arial", 12))
url_label.pack(side=tk.LEFT, padx=5)

url_entry = tk.Entry(input_frame, width=60, font=("Arial", 12))
url_entry.pack(side=tk.LEFT, padx=5)

scan_button = tk.Button(input_frame, text="Start Scan", font=("Arial", 12), command=run_scanner)
scan_button.pack(side=tk.LEFT, padx=5)

# Results Frame
results_frame = tk.Frame(root, pady=10)
results_frame.pack(fill=tk.BOTH, expand=True)

results_box = scrolledtext.ScrolledText(results_frame, font=("Courier New", 11), wrap=tk.WORD, height=20)
results_box.pack(fill=tk.BOTH, expand=True)

# Action Buttons Frame
action_frame = tk.Frame(root, pady=10)
action_frame.pack(fill=tk.X)

save_button = tk.Button(action_frame, text="Save Results", font=("Arial", 12), command=save_results)
save_button.pack(side=tk.LEFT, padx=5)

clear_button = tk.Button(action_frame, text="Clear Results", font=("Arial", 12), command=clear_results)
clear_button.pack(side=tk.LEFT, padx=5)

# Progress Bar
progress_bar = Progressbar(root, orient=tk.HORIZONTAL, length=100, mode='determinate')
progress_bar.pack(fill=tk.X, pady=10, padx=10)

# Run GUI
root.mainloop()
