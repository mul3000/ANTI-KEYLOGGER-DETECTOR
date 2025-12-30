import psutil

def monitor_processes():
    print("Monitoring running processes...")

    for proc in psutil.process_iter(['pid', 'name']):
        try:
            if 'keylog' in proc.info['name'].lower():
                print(f"[!] Suspicious process: {proc.info['name']} (PID: {proc.info['pid']})")
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
