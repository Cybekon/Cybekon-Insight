import os
from contextlib import closing
from http.client import HTTPException, HTTPSConnection, InvalidURL
from urllib.parse import quote, urlencode


class TelegramNotifier:
    def __init__(self) -> None:
        self.token = os.getenv("TELEGRAM_TOKEN", "").strip()
        self.chat_id = os.getenv("CHAT_ID", "").strip()

    def send_alert(self, detection_result: dict) -> bool:
        """Return whether Telegram responded with HTTP 200."""
        if not self.token or not self.chat_id:
            print("[NOTIFIER] Telegram notification skipped. Configuration is incomplete.")
            return False

        try:
            message = (
                f"🚨 *CYBEKON INSIGHT SECURITY ALERT*\n"
                f"=================================\n"
                f"🔍 *Incident Rule:* `{detection_result['rule']}`\n"
                f"🌐 *Attacker IP:* `{detection_result['ip']}`\n"
                f"📋 *Raw Log Data:* \n`{detection_result['message']}`\n"
                f"=================================\n"
                f"🛡️ _Cybekon SOAR Active Response Module Triggered._"
            )
            body = urlencode(
                {
                    "chat_id": self.chat_id,
                    "text": message.replace(self.token, "[redacted]"),
                    "parse_mode": "Markdown",
                }
            ).encode("ascii")
            target = f"/bot{quote(self.token, safe=':')}/sendMessage"

            # The request target carries the token. Keep wire debugging off.
            with closing(HTTPSConnection("api.telegram.org", timeout=5)) as connection:
                connection.set_debuglevel(0)
                connection.request(
                    "POST",
                    target,
                    body=body,
                    headers={"Content-Type": "application/x-www-form-urlencoded"},
                )
                with closing(connection.getresponse()) as response:
                    status = response.status
        except TimeoutError:
            print("[NOTIFIER ERROR] Telegram request timed out.")
            return False
        except (InvalidURL, KeyError, TypeError, ValueError):
            print("[NOTIFIER ERROR] Telegram request is invalid.")
            return False
        except OSError:
            print("[NOTIFIER ERROR] Telegram connection failed.")
            return False
        except HTTPException:
            print("[NOTIFIER ERROR] Telegram sent an invalid HTTP response.")
            return False
        except Exception:
            print("[NOTIFIER ERROR] Telegram notification failed unexpectedly.")
            return False

        if status == 200:
            return True
        if status == 429:
            print("[NOTIFIER ERROR] Telegram rate limit reached.")
        else:
            print("[NOTIFIER ERROR] Telegram returned an unsuccessful HTTP status.")
        return False
