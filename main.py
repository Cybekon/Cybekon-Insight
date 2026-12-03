"""Run the monitor from a development checkout."""

from src.monitor_cli import main, run_with_shutdown


def run_cli() -> int:
    from dotenv import load_dotenv

    def start(stop_requested):
        load_dotenv()
        return main(stop_requested=stop_requested)

    return run_with_shutdown(start)


if __name__ == "__main__":
    raise SystemExit(run_cli())
