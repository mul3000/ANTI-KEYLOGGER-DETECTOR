# SAFE TEST FILE — NOT A REAL KEYLOGGER
# This file is ONLY for testing your Anti‑Keylogger Detector.

import smtplib
import ctypes
import time

# Suspicious patterns your scanner detects:
smtp_server = "smtp.gmail.com"
dll_import = "ws2_32.dll"
keyboard_check = "getasynckeystate"
event_call = "keybd_event"

def fake_capture():
    # Fake key capture text (not functional)
    data = "User pressed: A"
    return data

def fake_send(data):
    # Pretend to send data (does nothing)
    print("Pretending to send data:", data)

for i in range(3):
    captured = fake_capture()
    fake_send(captured)
    time.sleep(1)

print("SAFE TEST FILE COMPLETE")
