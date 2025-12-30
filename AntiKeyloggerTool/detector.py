import os

# List of known suspicious filenames (add more later)
KNOWN_KEYLOGGERS = ['logkeys.exe', 'keylogger.dll', 'keycapture.py']

def scan_directories(path='C:\\'):
    print("Scanning for known keyloggers...")

    for root, dirs, files in os.walk(path):
        for file in files:
            if file.lower() in KNOWN_KEYLOGGERS:
                print(f"[!] Suspicious file found: {os.path.join(root, file)}")
