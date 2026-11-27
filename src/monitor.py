import time
import os


def tail_file(filename):
    # If there is no file, stay on standby at the system's helm instead of shutting down
    if not os.path.exists(filename):
        print(f"[*] [MONITOR] Waiting for log file to be created: {filename}")
        while not os.path.exists(filename):
            time.sleep(1)

    try:
        # Keep undecodable bytes visible so they cannot turn an invalid token into a valid one.
        with open(filename, 'r', encoding='utf-8', errors='replace') as f:
            f.seek(0, os.SEEK_END)

            fragments = []
            while True:
                line = f.readline()
                if not line:
                    time.sleep(0.1)  # do not tire the processor
                    continue
                fragments.append(line)
                if line.endswith('\n'):
                    yield ''.join(fragments).removesuffix('\n')
                    fragments.clear()

    except PermissionError:
        print(
            f"[-] [ERROR] Permission denied for file: {filename}. "
            "Grant the monitoring account read access to the file."
        )
