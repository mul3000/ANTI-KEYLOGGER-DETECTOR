import os
import shutil
import datetime
import tkinter as tk
from tkinter import messagebox, filedialog, scrolledtext
import psutil
import threading
import time
import subprocess
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
import winreg

SUSPICIOUS_KEYLOG_APIS = [
    "setwindowshookex", "wh_keyboard_ll", "getasynckeystate", "getkeystate", "keybd_event",
    "sendinput", "getforegroundwindow", "getwindowtext", "callnexthookex", "readconsoleinput",
    "readconsoleinputw", "peekmessage", "sendmessage", "postmessage", "dispatchmessage"
]
NETWORK_BEACON_STRINGS = [
    "smtp.gmail.com", "smtp.live.com", "smtp.office365.com",
    "smtp.mail.yahoo.com", "smtp.aol.com", "smtp.att.yahoo.com",
    "port 465", "port 587", "http://", "https://", "ftp://", "ws2_32.dll"
]
PERSISTENCE_STRINGS = [
    "runonce", "run key", "autorun", "startup", "registry", "schtasks", "taskschd",
]
SUSPICIOUS_PROCESS_NAMES = ["keylog", "keystroke", "keyboard", "inputlog", "logger"]
SUSPICIOUS_PORTS = {21, 25, 80, 110, 143, 443, 465, 587, 993, 995, 2525, 8080}
PYTHON_KEYLOGGER_MARKERS = [
    "pynput", "keyboard", "listener", "keylogger", "keylog", "keymap", "keycode",
    "press", "release", "write_to_file", "on_press", "on_release"
]

EXCLUDED_DIRS = ['\\windows', '\\program files', '\\program files (x86)', '\\appdata', '\\$recycle.bin']
EXCLUDED_FILES = {'detector.py', 'directory_scanner.py', 'main.py', 'monitor.py', 'antikeyloggertool'}
MAX_SCAN_BYTES = 1_000_000
# Threshold to report a file/process/autorun as suspicious; raise to reduce false positives.
SUSPICIOUS_THRESHOLD = 20
ALLOWLIST_DIRS = [os.path.abspath(os.getcwd()).lower()]
found_files = []
scanning = True
quarantined_records = []
detection_details = {}

WATCH_FOLDER = os.path.join(os.environ['USERPROFILE'], 'Downloads')
QUARANTINE_DIR = os.path.join(os.environ['USERPROFILE'], 'Desktop', 'AntiKeylogger_Quarantine')


def record_detection(path, score, reasons, pid=None, source=None):
    existing = detection_details.get(path, {"score": 0, "reasons": [], "pids": set(), "sources": set()})
    existing["score"] = max(existing["score"], score)
    existing["sources"].add(source or "unknown")
    if pid is not None:
        existing["pids"].add(pid)
    for reason in reasons:
        if reason not in existing["reasons"]:
            existing["reasons"].append(reason)
    detection_details[path] = existing


def analyze_file(filepath):
    details = {"score": 0, "reasons": []}
    if os.path.basename(filepath).lower() in EXCLUDED_FILES:
        return details
    # Scan common executable/script types plus plain text for indicators
    if not filepath.lower().endswith(('.py', '.exe', '.dll', '.bat', '.cmd', '.txt')):
        return details
    lower_path = filepath.lower()
    if not any(lower_path.startswith(allowed) for allowed in ALLOWLIST_DIRS) and any(
        folder in lower_path for folder in ["\\appdata\\roaming", "\\appdata\\local\\temp", "\\downloads", "\\temp"]
    ):
        details["score"] += 10
        details["reasons"].append("Located in user-writable path often abused by malware")
    if "keylog" in lower_path:
        details["score"] += 10
        details["reasons"].append("Path/name includes 'keylog'")
    try:
        mode = 'rb' if filepath.lower().endswith(('.exe', '.dll')) else 'r'
        with open(filepath, mode, errors='ignore') as f:
            raw = f.read(MAX_SCAN_BYTES)
        content = raw
        if isinstance(raw, bytes):
            content = raw.decode(errors='ignore')
        text = content.lower()
        if any(token in text for token in PYTHON_KEYLOGGER_MARKERS):
            details["score"] += 15
            details["reasons"].append("Contains Python keylogger-style keywords (pynput/keyboard/press/release)")
        if any(sig in text for sig in SUSPICIOUS_KEYLOG_APIS):
            details["score"] += 30
            details["reasons"].append("Contains keyboard hook or keystate API references")
        if any(sig in text for sig in NETWORK_BEACON_STRINGS):
            details["score"] += 15
            details["reasons"].append("Contains SMTP/HTTP/network beacon strings")
        if any(sig in text for sig in PERSISTENCE_STRINGS):
            details["score"] += 10
            details["reasons"].append("Contains persistence-related strings (autorun/task)")
        if "screenshot" in text or "screen grab" in text:
            details["score"] += 5
            details["reasons"].append("Mentions screen capture alongside keylogging APIs")
    except Exception:
        # If we cannot read the file, keep it neutral instead of failing the scan
        return details
    details["score"] = min(details["score"], 100)
    return details


class DownloadEventHandler(FileSystemEventHandler):
    def on_created(self, event):
        if not event.is_directory and scan_file_for_keylogger(event.src_path):
            root = tk.Tk()
            root.withdraw()
            messagebox.showwarning("Keylogger Detected", f"Suspicious file detected:\n{event.src_path}")
            root.destroy()


def start_download_monitor():
    observer = Observer()
    event_handler = DownloadEventHandler()
    observer.schedule(event_handler, WATCH_FOLDER, recursive=False)
    observer_thread = threading.Thread(target=observer.start, daemon=True)
    observer_thread.start()
    return observer


def scan_file_for_keylogger(filepath):
    analysis = analyze_file(filepath)
    is_suspicious = analysis["score"] >= SUSPICIOUS_THRESHOLD
    if is_suspicious:
        record_detection(filepath, analysis["score"], analysis["reasons"], source="file_scan")
    return is_suspicious


def scan_selected_folder(path):
    results = []
    output_box.insert(tk.END, f"\U0001F4C1 Scanning .py and .exe files in: {path}\n")
    try:
        for root, dirs, files in os.walk(path):
            for file in files:
                if not file.lower().endswith(('.py', '.exe', '.dll', '.bat', '.cmd', '.txt')):
                    continue
                full_path = os.path.join(root, file)
                if scan_file_for_keylogger(full_path):
                    results.append(full_path)
    except Exception as e:
        output_box.insert(tk.END, f"\u26A0\uFE0F Error scanning {path}: {e}\n")
    update_scan_results(results)


def run_auto_scan_c():
    results = []
    output_box.insert(tk.END, "\U0001F50D  Scanning For suspicious Files...\n")
    try:
        for root, dirs, files in os.walk("C:\\"):
            if any(excl in root.lower() for excl in EXCLUDED_DIRS):
                continue
            for file in files:
                if not file.lower().endswith(('.py', '.exe', '.dll', '.bat', '.cmd', '.txt')):
                    continue
                full_path = os.path.join(root, file)
                if scan_file_for_keylogger(full_path):
                    results.append(full_path)
    except Exception as e:
        output_box.insert(tk.END, f"\u26A0\uFE0F Error scanning C: {e}\n")
    update_scan_results(results)


def extract_path_from_command(command):
    if not command:
        return None
    cmd = command.strip()
    if cmd.startswith('"'):
        end_quote = cmd.find('"', 1)
        if end_quote != -1:
            return cmd[1:end_quote]
    return cmd.split()[0]


def read_autorun_entries():
    autorun_paths = []
    autorun_keys = [
        (winreg.HKEY_CURRENT_USER, r"Software\\Microsoft\\Windows\\CurrentVersion\\Run"),
        (winreg.HKEY_CURRENT_USER, r"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\\Microsoft\\Windows\\CurrentVersion\\Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce")
    ]
    for root, subkey in autorun_keys:
        try:
            with winreg.OpenKey(root, subkey) as key:
                for i in range(winreg.QueryInfoKey(key)[1]):
                    try:
                        _, value, _ = winreg.EnumValue(key, i)
                        path = extract_path_from_command(value)
                        if path and os.path.exists(path):
                            autorun_paths.append((path, subkey))
                    except OSError:
                        continue
        except OSError:
            continue
    startup_folder = os.path.join(os.environ.get('APPDATA', ''), "Microsoft\\Windows\\Start Menu\\Programs\\Startup")
    if os.path.isdir(startup_folder):
        for name in os.listdir(startup_folder):
            if not name.lower().endswith(('.lnk', '.exe', '.bat', '.cmd')):
                continue
            full_path = os.path.join(startup_folder, name)
            autorun_paths.append((full_path, "Startup Folder"))
    return autorun_paths


def scan_autorun_locations():
    results = []
    output_box.insert(tk.END, "\n\U0001F4E4 Checking autorun entries...\n")
    for path, source in read_autorun_entries():
        analysis = analyze_file(path)
        score = analysis["score"] + 10  # bonus for persistence location
        reasons = analysis["reasons"] + [f"Registered for autorun ({source})"]
        if score >= SUSPICIOUS_THRESHOLD:
            record_detection(path, score, reasons, source="autorun")
            if path not in results:
                results.append(path)
    if not results:
        output_box.insert(tk.END, "No suspicious autorun entries detected.\n")
    return results


def scan_running_processes():
    results = []
    output_box.insert(tk.END, "\n\U0001F575\uFE0F\u200D♂️  Scanning running processes for keylogging behavior...\n")
    for proc in psutil.process_iter(['pid', 'name', 'exe']):
        try:
            pid = proc.info['pid']
            name = (proc.info.get('name') or "").lower()
            exe_path = proc.info.get('exe')
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
        if not exe_path or not os.path.exists(exe_path):
            continue
        analysis = analyze_file(exe_path)
        score = analysis["score"]
        reasons = list(analysis["reasons"])
        if any(marker in name for marker in SUSPICIOUS_PROCESS_NAMES):
            score += 15
            reasons.append(f"Process name looks suspicious: {name}")
        try:
            connections = proc.connections(kind='inet')
            if any(conn.status == psutil.CONN_ESTABLISHED for conn in connections):
                score += 10
                reasons.append("Has active network connection")
            if any((conn.laddr and conn.laddr.port in SUSPICIOUS_PORTS) or (conn.raddr and conn.raddr.port in SUSPICIOUS_PORTS) for conn in connections):
                score += 5
                reasons.append("Communicates over common exfiltration ports")
        except (psutil.AccessDenied, psutil.NoSuchProcess):
            pass
        if score >= SUSPICIOUS_THRESHOLD:
            record_detection(exe_path, score, reasons, pid=pid, source="process")
            if exe_path not in results:
                results.append(exe_path)
    if not results:
        output_box.insert(tk.END, "No suspicious processes detected.\n")
    return results


def scan_behavioral_surfaces():
    results = []
    results.extend(scan_running_processes())
    results.extend(scan_autorun_locations())
    # Make list unique while preserving order
    unique_results = []
    seen = set()
    for item in results:
        if item not in seen:
            unique_results.append(item)
            seen.add(item)
    update_scan_results(unique_results)


def update_scan_results(results):
    global found_files, scanning
    file_listbox.delete(0, tk.END)
    file_info_box.delete('1.0', tk.END)
    output_box.insert(tk.END, "\n\U0001F9FE Scan complete.\n")
    found_files.clear()
    unique_results = []
    for item in results:
        if item not in unique_results:
            unique_results.append(item)
    if unique_results:
        for i, f in enumerate(unique_results):
            file_listbox.insert(i, f)
            details = detection_details.get(f)
            if details:
                preview = "; ".join(details.get("reasons", [])[:3]) or "Suspicious activity detected"
                output_box.insert(tk.END, f"- {os.path.basename(f)} (score {details['score']}): {preview}\n")
        found_files.extend(unique_results)
        file_listbox.selection_set(0)
        on_detected_selection(None)
        output_box.insert(tk.END, f"\n[!] Found {len(unique_results)} suspicious item(s).\n")
        messagebox.showwarning("Scan Complete", f"{len(unique_results)} suspicious files found.")
    else:
        output_box.insert(tk.END, "\n\u2705 No suspicious files found.\n")
        messagebox.showinfo("Scan Complete", "No suspicious files found.")
    spinner_label.config(text="\u2705 Scan Complete.")


def spinner_animation():
    spinner = ['|', '/', '-', '\\']
    i = 0
    while scanning:
        spinner_label.config(text=f"Scanning... {spinner[i % 4]}")
        i += 1
        time.sleep(0.2)


def run_selected_scan():
    selected_path = filedialog.askdirectory()
    if not selected_path:
        return
    run_scan(lambda: scan_selected_folder(selected_path))


def run_auto_scan():
    run_scan(run_auto_scan_c)


def run_behavior_scan():
    run_scan(scan_behavioral_surfaces)


def run_scan(scan_function):
    global found_files, scanning
    file_listbox.delete(0, tk.END)
    file_info_box.delete('1.0', tk.END)
    output_box.delete('1.0', tk.END)
    found_files.clear()
    detection_details.clear()
    scanning = True
    threading.Thread(target=spinner_animation, daemon=True).start()
    scan_function()
    scanning = False


def delete_selected_file():
    selection = file_listbox.curselection()
    if not selection:
        messagebox.showinfo("No Selection", "Please select a file to delete.")
        return
    file_to_delete = file_listbox.get(selection[0])
    confirm = messagebox.askyesno("Confirm Delete", f"Delete this file?\n{file_to_delete}")
    if confirm:
        try:
            os.remove(file_to_delete)
            file_listbox.delete(selection[0])
            file_info_box.delete('1.0', tk.END)
            output_box.insert(tk.END, f"\U0001F5D1 Deleted: {file_to_delete}\n")
        except Exception as e:
            messagebox.showerror("Error", f"Failed to delete file.\n{e}")


def delete_all_files():
    if not found_files:
        messagebox.showinfo("No Files", "No suspicious files to delete.")
        return
    confirm = messagebox.askyesno("Confirm Delete All", f"Delete all {len(found_files)} detected files?")
    if not confirm:
        return
    success_count = 0
    for file in found_files[:]:
        try:
            os.remove(file)
            output_box.insert(tk.END, f"Deleted: {file}\n")
            success_count += 1
            file_listbox.delete(0)
            found_files.remove(file)
        except Exception as e:
            output_box.insert(tk.END, f"Failed to delete: {file} - {e}\n")
    file_info_box.delete('1.0', tk.END)
    messagebox.showinfo("Delete All Complete", f"Deleted {success_count} file(s).")


def open_file_location():
    selection = file_listbox.curselection()
    if not selection:
        messagebox.showinfo("No Selection", "Please select a file.")
        return
    path = found_files[selection[0]]
    subprocess.Popen(f'explorer /select,"{path}"')


def read_file_preview(path, max_bytes=800):
    if os.path.isdir(path):
        return "Preview not available for folders."
    try:
        with open(path, 'rb') as f:
            data = f.read(max_bytes)
        try:
            text = data.decode('utf-8', errors='replace')
        except Exception:
            text = repr(data)
        return text
    except Exception as e:
        return f"Unable to read file content: {e}"


def display_quarantine_details(index):
    quarantine_info_box.delete('1.0', tk.END)
    if index < 0 or index >= len(quarantined_records):
        return
    record = quarantined_records[index]
    lines = [
        f"File: {os.path.basename(record['quarantine_path'])}",
        f"Original Path: {record['original_path']}",
        f"Quarantined At: {record['quarantined_at']}",
        f"Downloaded/Created: {record['created_at']}",
        f"Last Modified: {record['modified_at']}",
        "Preview:",
        record['preview']
    ]
    quarantine_info_box.insert(tk.END, "\n".join(lines))


def on_quarantine_selection(event):
    selection = quarantine_listbox.curselection()
    if not selection:
        quarantine_info_box.delete('1.0', tk.END)
        return
    display_quarantine_details(selection[0])


def human_size(num_bytes):
    step = 1024.0
    for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
        if num_bytes < step:
            return f"{num_bytes:.1f} {unit}"
        num_bytes /= step
    return f"{num_bytes:.1f} PB"


def describe_detected_file(path):
    if not os.path.exists(path):
        return "File missing on disk."
    try:
        size = os.path.getsize(path)
        created_at = datetime.datetime.fromtimestamp(os.path.getctime(path)).strftime("%Y-%m-%d %H:%M:%S")
        modified_at = datetime.datetime.fromtimestamp(os.path.getmtime(path)).strftime("%Y-%m-%d %H:%M:%S")
        preview = read_file_preview(path)
        details = detection_details.get(path)
        lines = [
            f"Name: {os.path.basename(path)}",
            f"Path: {path}",
            f"Size: {human_size(size)}",
            f"Created: {created_at}",
            f"Modified: {modified_at}",
            "",
        ]
        if details:
            lines.append(f"Suspicion Score: {details.get('score', 0)}")
            if details.get("pids"):
                lines.append(f"Observed PIDs: {', '.join(str(pid) for pid in sorted(details['pids']))}")
            if details.get("reasons"):
                lines.append("Reasons:")
                lines.extend(f"- {reason}" for reason in details["reasons"])
            lines.append("")
        lines.extend([
            "Preview:",
            preview
        ])
        return "\n".join(lines)
    except Exception as e:
        return f"Unable to read metadata: {e}"


def on_detected_selection(event):
    file_info_box.delete('1.0', tk.END)
    selection = file_listbox.curselection()
    if not selection:
        return
    path = file_listbox.get(selection[0])
    file_info_box.insert(tk.END, describe_detected_file(path))


def ensure_quarantine_directory():
    os.makedirs(QUARANTINE_DIR, exist_ok=True)


def unique_quarantine_destination(source_path, dest_dir=QUARANTINE_DIR):
    base_name = os.path.basename(source_path.rstrip(os.sep)) or "quarantined_item"
    destination = os.path.join(dest_dir, base_name)
    if not os.path.exists(destination):
        return destination
    stem, ext = os.path.splitext(base_name)
    counter = 1
    while True:
        candidate = os.path.join(dest_dir, f"{stem}_{counter}{ext}")
        if not os.path.exists(candidate):
            return candidate
        counter += 1


def quarantine_path(source_path, move_file=True, destination_dir=None):
    if not os.path.exists(source_path):
        output_box.insert(tk.END, f"Skipped quarantine, missing file: {source_path}\n")
        return
    created_at = datetime.datetime.fromtimestamp(os.path.getctime(source_path)).strftime("%Y-%m-%d %H:%M:%S")
    modified_at = datetime.datetime.fromtimestamp(os.path.getmtime(source_path)).strftime("%Y-%m-%d %H:%M:%S")
    try:
        preview = read_file_preview(source_path)
        quarantine_location = source_path
        if move_file:
            dest_dir = destination_dir or QUARANTINE_DIR
            os.makedirs(dest_dir, exist_ok=True)
            destination = unique_quarantine_destination(source_path, dest_dir)
            shutil.move(source_path, destination)
            quarantine_location = destination
        record = {
            "original_path": source_path,
            "quarantine_path": quarantine_location,
            "created_at": created_at,
            "modified_at": modified_at,
            "quarantined_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "preview": preview
        }
        quarantined_records.append(record)
        quarantine_listbox.insert(tk.END, os.path.basename(quarantine_location))
        display_quarantine_details(len(quarantined_records) - 1)
        if move_file:
            # Clean up detection list since the file/folder is now moved
            if source_path in found_files:
                found_files.remove(source_path)
                items = list(file_listbox.get(0, tk.END))
                if source_path in items:
                    file_listbox.delete(items.index(source_path))
                file_info_box.delete('1.0', tk.END)
            output_box.insert(tk.END, f"Moved to quarantine: {quarantine_location}\n")
        else:
            output_box.insert(tk.END, f"Marked as quarantined (not moved): {source_path}\n")
    except Exception as e:
        messagebox.showerror("Quarantine Failed", f"Could not quarantine file or folder.\n{e}")


def quarantine_selected_file():
    selection = file_listbox.curselection()
    if not selection:
        messagebox.showinfo("No Selection", "Please select a file to quarantine.")
        return
    source_path = file_listbox.get(selection[0])
    quarantine_path(source_path, move_file=False)


def move_selected_file_to_quarantine():
    selection = file_listbox.curselection()
    if not selection:
        messagebox.showinfo("No Selection", "Please select a file to move to quarantine.")
        return
    source_path = file_listbox.get(selection[0])
    dest_dir = filedialog.askdirectory(title="Select destination folder for quarantine")
    if not dest_dir:
        return
    quarantine_path(source_path, move_file=True, destination_dir=dest_dir)


def delete_quarantined_file():
    selection = quarantine_listbox.curselection()
    if not selection:
        messagebox.showinfo("No Selection", "Select a quarantined file to delete.")
        return
    idx = selection[0]
    record = quarantined_records[idx]
    confirm = messagebox.askyesno(
        "Delete Quarantined File",
        f"Permanently delete this quarantined file?\n{record['quarantine_path']}"
    )
    if not confirm:
        return
    try:
        if os.path.exists(record["quarantine_path"]):
            os.remove(record["quarantine_path"])
        quarantined_records.pop(idx)
        quarantine_listbox.delete(idx)
        quarantine_info_box.delete('1.0', tk.END)
        # Remove from detected list if still present
        if record["quarantine_path"] in found_files:
            found_files.remove(record["quarantine_path"])
            items = list(file_listbox.get(0, tk.END))
            if record["quarantine_path"] in items:
                file_listbox.delete(items.index(record["quarantine_path"]))
        if quarantined_records:
            quarantine_listbox.selection_set(0)
            display_quarantine_details(0)
        output_box.insert(tk.END, f"\U0001F5D1 Deleted quarantined file: {record['quarantine_path']}\n")
    except Exception as e:
        messagebox.showerror("Delete Failed", f"Could not delete quarantined file.\n{e}")


def clear_quarantine_list():
    if not quarantined_records:
        messagebox.showinfo("No Quarantined Files", "No quarantined entries to clear.")
        return
    confirm = messagebox.askyesno(
        "Clear Quarantine List",
        "Clear quarantined entries from the list? Files will NOT be deleted."
    )
    if not confirm:
        return
    quarantined_records.clear()
    quarantine_listbox.delete(0, tk.END)
    quarantine_info_box.delete('1.0', tk.END)
    output_box.insert(tk.END, "Cleared quarantine list (files not deleted).\n")


# GUI Setup
window = tk.Tk()
window.title("Keylogger Detector")
window.geometry("900x620")
main_panel = tk.Frame(window)
main_panel.pack(pady=10)
shared_width = 55
shared_height = 12
shared_font = ("Courier", 9)

# LEFT
left_column = tk.Frame(main_panel)
left_column.pack(side=tk.LEFT, padx=10)
scanner_frame = tk.Frame(left_column, bd=2, relief=tk.GROOVE, padx=10, pady=10)
scanner_frame.pack()
tk.Label(scanner_frame, text="Scanner Options", font=('Arial', 10, 'bold')).pack(pady=(0, 5))
tk.Button(scanner_frame, text="Scan Selected Folder", command=lambda: threading.Thread(target=run_selected_scan, daemon=True).start(), font=('Arial', 10), width=25).pack(pady=5)
tk.Button(scanner_frame, text="Auto Scan (C:\\)", command=lambda: threading.Thread(target=run_auto_scan, daemon=True).start(), font=('Arial', 10), width=25).pack(pady=5)
tk.Button(scanner_frame, text="Scan Processes & Autoruns", command=lambda: threading.Thread(target=run_behavior_scan, daemon=True).start(), font=('Arial', 10), width=25).pack(pady=5)
tk.Label(left_column, text="Scan Results", font=('Arial', 10, 'bold')).pack()
output_frame = tk.Frame(left_column)
output_frame.pack(pady=(10, 0))
output_scrollbar_y = tk.Scrollbar(output_frame, orient=tk.VERTICAL)
output_scrollbar_y.pack(side=tk.RIGHT, fill=tk.Y)
output_scrollbar_x = tk.Scrollbar(output_frame, orient=tk.HORIZONTAL)
output_scrollbar_x.pack(side=tk.BOTTOM, fill=tk.X)
output_box = scrolledtext.ScrolledText(
    output_frame, wrap=tk.NONE, width=shared_width, height=shared_height, font=shared_font,
    yscrollcommand=output_scrollbar_y.set, xscrollcommand=output_scrollbar_x.set
)
output_box.pack(side=tk.LEFT, fill=tk.BOTH)
output_scrollbar_y.config(command=output_box.yview)
output_scrollbar_x.config(command=output_box.xview)

# RIGHT
right_column = tk.Frame(main_panel)
right_column.pack(side=tk.LEFT, padx=10)
actions_row = tk.Frame(right_column)
actions_row.pack()

quarantine_frame = tk.Frame(actions_row, bd=2, relief=tk.GROOVE, padx=10, pady=10)
quarantine_frame.pack(side=tk.LEFT, padx=5)
tk.Label(quarantine_frame, text="Quarantine", font=('Arial', 10, 'bold')).pack(pady=(0, 5))
tk.Button(quarantine_frame, text="Quarantine Selected (Scan Results)", command=quarantine_selected_file, font=('Arial', 10), width=25).pack(pady=2)
tk.Button(quarantine_frame, text=" Move Quarantine to Selected Folder", command=move_selected_file_to_quarantine, font=('Arial', 10), width=25).pack(pady=2)
tk.Button(quarantine_frame, text="Clear Quarantine List", command=clear_quarantine_list, font=('Arial', 10), width=25).pack(pady=2)
tk.Label(quarantine_frame, text="Quarantined Files", font=('Arial', 10, 'bold')).pack()
quarantine_list_frame = tk.Frame(quarantine_frame)
quarantine_list_frame.pack(pady=(5, 0))
quarantine_scrollbar_y = tk.Scrollbar(quarantine_list_frame, orient=tk.VERTICAL)
quarantine_scrollbar_y.pack(side=tk.RIGHT, fill=tk.Y)
quarantine_scrollbar_x = tk.Scrollbar(quarantine_list_frame, orient=tk.HORIZONTAL)
quarantine_scrollbar_x.pack(side=tk.BOTTOM, fill=tk.X)
quarantine_listbox = tk.Listbox(
    quarantine_list_frame, width=shared_width, height=7, font=shared_font,
    yscrollcommand=quarantine_scrollbar_y.set, xscrollcommand=quarantine_scrollbar_x.set,
    selectmode=tk.BROWSE, exportselection=0
)
quarantine_listbox.pack(side=tk.LEFT, fill=tk.BOTH)
quarantine_scrollbar_y.config(command=quarantine_listbox.yview)
quarantine_scrollbar_x.config(command=quarantine_listbox.xview)
quarantine_listbox.bind('<<ListboxSelect>>', on_quarantine_selection)
tk.Label(quarantine_frame, text="Quarantine Details", font=('Arial', 10, 'bold')).pack(pady=(8, 2))
quarantine_info_box = scrolledtext.ScrolledText(quarantine_frame, wrap=tk.WORD, width=shared_width, height=6, font=shared_font)
quarantine_info_box.pack(pady=(0, 5))

files_frame = tk.Frame(actions_row, bd=2, relief=tk.GROOVE, padx=10, pady=10)
files_frame.pack(side=tk.LEFT, padx=5, anchor='n')
delete_frame = tk.Frame(files_frame)
delete_frame.pack(pady=(0, 8))
tk.Label(delete_frame, text="Delete Options", font=('Arial', 10, 'bold')).pack(pady=(0, 5))
tk.Button(delete_frame, text="Delete Selected", command=delete_selected_file, fg="red", font=('Arial', 10), width=25).pack(pady=2)
tk.Button(delete_frame, text="Delete All", command=delete_all_files, fg="red", font=('Arial', 10), width=25).pack(pady=2)
tk.Button(delete_frame, text="Delete Quarantined File", command=delete_quarantined_file, fg="red", font=('Arial', 10), width=25).pack(pady=2)
tk.Label(files_frame, text="Detected Files", font=('Arial', 10, 'bold')).pack()
file_list_frame = tk.Frame(files_frame)
file_list_frame.pack(pady=(5, 0))
file_scrollbar_y = tk.Scrollbar(file_list_frame, orient=tk.VERTICAL)
file_scrollbar_y.pack(side=tk.RIGHT, fill=tk.Y)
file_scrollbar_x = tk.Scrollbar(file_list_frame, orient=tk.HORIZONTAL)
file_scrollbar_x.pack(side=tk.BOTTOM, fill=tk.X)
file_listbox = tk.Listbox(
    file_list_frame, width=shared_width, height=shared_height, font=shared_font,
    yscrollcommand=file_scrollbar_y.set, xscrollcommand=file_scrollbar_x.set,
    selectmode=tk.BROWSE, exportselection=0
)
file_listbox.pack(side=tk.LEFT, fill=tk.BOTH)
file_scrollbar_y.config(command=file_listbox.yview)
file_scrollbar_x.config(command=file_listbox.xview)
file_listbox.bind('<<ListboxSelect>>', on_detected_selection)
tk.Label(files_frame, text="Selected File Details", font=('Arial', 10, 'bold')).pack(pady=(10, 2))
file_info_box = scrolledtext.ScrolledText(files_frame, wrap=tk.WORD, width=shared_width, height=7, font=shared_font)
file_info_box.pack(pady=(0, 5))
spinner_label = tk.Label(window, text="", font=('Arial', 10, 'italic'))
spinner_label.pack(pady=5)

start_download_monitor()
window.mainloop()
