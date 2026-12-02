import os
import requests
from dotenv import load_dotenv

load_dotenv()

class AlertDispatcher:
    def __init__(self):
        self.telegram_token = os.getenv("TELEGRAM_BOT_TOKEN")
        self.chat_id = os.getenv("TELEGRAM_CHAT_ID")

    def dispatch_critical_alert(self, event_type: str, description: str, source_ip: str):
        if not self.telegram_token or not self.chat_id:
            print("[WARN] Telegram credentials not configured. Skipping alert dispatch.")
            return

        message = (
            f"🚨 **LOGSENTINEL AI - SECURITY ALERT** 🚨\n"
            f"• **Event:** {event_type}\n"
            f"• **Source IP:** {source_ip}\n"
            f"• **Description:** {description}"
        )
        
        url = f"https://api.telegram.org/bot{self.telegram_token}/sendMessage"
        payload = {"chat_id": self.chat_id, "text": message, "parse_mode": "Markdown"}
        
        try:
            response = requests.post(url, json=payload, timeout=5)
            response.raise_for_status()
            print("[INFO] Critical security alert successfully dispatched via Telegram.")
        except Exception as e:
            print(f"[ERROR] Failed to dispatch alert: {e}")
