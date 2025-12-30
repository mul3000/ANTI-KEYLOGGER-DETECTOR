from detector import scan_directories
from monitor import monitor_processes

def main():
    print("ANTI-KEYLOGGER DETECTOR")
    scan_directories()
    monitor_processes()

if __name__ == '__main__':
    main()