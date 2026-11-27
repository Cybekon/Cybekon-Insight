from dotenv import load_dotenv

from src.blocker import simulate_block
from src.config import load_config
from src.database import SecurityDB
from src.detector import DetectionEngine
from src.monitor import tail_file


def main() -> int:
    try:
        config = load_config()
    except ValueError as error:
        print(f"[CONFIG ERROR] {error}")
        return 2

    log_path = config["log_path"]
    threshold = config["threshold"]
    response_mode = config["response_mode"]
    window_minutes = 5

    print(f"Log file: {log_path}")
    print(f"Suspicious activity threshold: {threshold} events in {window_minutes} minutes")
    print(f"Response mode: {response_mode}")

    db = SecurityDB()
    engine = DetectionEngine()

    try:
        for line in tail_file(log_path):
            result = engine.analyze(line)
            if result is None:
                continue

            ip = result["ip"]
            if ip == "Unknown":
                print("[DETECTOR] Suspicious pattern matched without a source address.")
                continue

            db.save_alert(result)
            event_count = db.get_ip_count(ip, minutes=window_minutes)
            print(f"[DETECTOR] Suspicious events for {ip}: {event_count}/{threshold}")

            if event_count < threshold:
                continue

            print(f"[ALERT] Suspicious activity threshold reached for {ip}.")
            if response_mode == "monitor":
                print("[RESPONSE] Monitoring only. Firewall action skipped.")
            elif simulate_block(ip) == "simulated":
                print(f"[RESPONSE] Simulated block for {ip}. No firewall rule was applied.")
            else:
                print(f"[RESPONSE] Simulation unsuccessful for {ip}. Invalid IP address.")
    except KeyboardInterrupt:
        print("\nMonitoring stopped by user.")
    except Exception as error:
        print(f"\n[ERROR] Monitoring stopped: {error}")
        return 1

    return 0


if __name__ == "__main__":
    load_dotenv()
    raise SystemExit(main())
