"""
Notification system for React2Shell Scanner.

Supports:
- Discord webhooks
- Slack webhooks
- Generic webhook (POST JSON)
"""

import os
import json
import requests
from typing import Optional, Dict, Any
from datetime import datetime


class Notifier:
    """
    Send notifications when important events occur (RCE confirmed, scan complete, etc.)
    """

    def __init__(
        self,
        webhook_url: Optional[str] = None,
        webhook_type: str = "auto",
        enabled: bool = True,
        verbose: bool = False
    ):
        """
        Initialize notifier.

        Args:
            webhook_url: Webhook URL (or NOTIFY_WEBHOOK env var)
            webhook_type: 'discord', 'slack', or 'auto' (detect from URL)
            enabled: Whether notifications are enabled
            verbose: Verbose output
        """
        self.webhook_url = webhook_url or os.environ.get('NOTIFY_WEBHOOK')
        self.enabled = enabled and bool(self.webhook_url)
        self.verbose = verbose

        # Auto-detect webhook type from URL
        if webhook_type == "auto" and self.webhook_url:
            if "discord" in self.webhook_url.lower():
                self.webhook_type = "discord"
            elif "slack" in self.webhook_url.lower():
                self.webhook_type = "slack"
            else:
                self.webhook_type = "generic"
        else:
            self.webhook_type = webhook_type

        # Stats
        self.notifications_sent = 0
        self.notifications_failed = 0

    def _format_discord(self, title: str, message: str, color: int = 0xFF0000, fields: Optional[Dict] = None) -> Dict:
        """Format message for Discord webhook."""
        embed = {
            "title": title,
            "description": message,
            "color": color,
            "timestamp": datetime.utcnow().isoformat(),
            "footer": {"text": "React2Shell Scanner"}
        }

        if fields:
            embed["fields"] = [
                {"name": k, "value": str(v), "inline": True}
                for k, v in fields.items()
            ]

        return {"embeds": [embed]}

    def _format_slack(self, title: str, message: str, fields: Optional[Dict] = None) -> Dict:
        """Format message for Slack webhook."""
        blocks = [
            {
                "type": "header",
                "text": {"type": "plain_text", "text": title}
            },
            {
                "type": "section",
                "text": {"type": "mrkdwn", "text": message}
            }
        ]

        if fields:
            field_text = "\n".join([f"*{k}:* {v}" for k, v in fields.items()])
            blocks.append({
                "type": "section",
                "text": {"type": "mrkdwn", "text": field_text}
            })

        return {"blocks": blocks}

    def _format_generic(self, title: str, message: str, fields: Optional[Dict] = None) -> Dict:
        """Format message for generic webhook."""
        return {
            "title": title,
            "message": message,
            "timestamp": datetime.utcnow().isoformat(),
            "fields": fields or {}
        }

    def send(
        self,
        title: str,
        message: str,
        color: int = 0xFF0000,
        fields: Optional[Dict] = None
    ) -> bool:
        """
        Send a notification.

        Args:
            title: Notification title
            message: Notification message
            color: Color for Discord embeds (default: red)
            fields: Additional fields to include

        Returns:
            True if sent successfully, False otherwise
        """
        if not self.enabled:
            return False

        try:
            # Format based on webhook type
            if self.webhook_type == "discord":
                payload = self._format_discord(title, message, color, fields)
            elif self.webhook_type == "slack":
                payload = self._format_slack(title, message, fields)
            else:
                payload = self._format_generic(title, message, fields)

            # Send webhook
            response = requests.post(
                self.webhook_url,
                json=payload,
                headers={"Content-Type": "application/json"},
                timeout=10
            )

            if response.status_code in [200, 204]:
                self.notifications_sent += 1
                if self.verbose:
                    print(f"[NOTIFY] Sent: {title}")
                return True
            else:
                self.notifications_failed += 1
                if self.verbose:
                    print(f"[NOTIFY] Failed ({response.status_code}): {title}")
                return False

        except Exception as e:
            self.notifications_failed += 1
            if self.verbose:
                print(f"[NOTIFY] Error: {str(e)[:100]}")
            return False

    def notify_rce_confirmed(
        self,
        url: str,
        payload: str,
        endpoint: str,
        os_type: str = "unknown",
        waf_bypass: Optional[str] = None,
        ai_generated: bool = False
    ) -> bool:
        """
        Send notification for confirmed RCE.

        Args:
            url: Target URL
            payload: Payload that worked
            endpoint: Endpoint that was vulnerable
            os_type: Detected OS type
            waf_bypass: WAF bypass technique used (if any)
            ai_generated: Whether payload was AI-generated
        """
        title = "🚨 RCE CONFIRMED!"

        message = f"**Target:** {url}\n**Endpoint:** {endpoint}\n**OS:** {os_type}"

        if ai_generated:
            message += "\n**AI Generated:** Yes ✨"

        fields = {
            "Payload": payload[:50],
            "WAF Bypass": waf_bypass or "None",
        }

        return self.send(title, message, color=0xFF0000, fields=fields)

    def notify_scan_complete(
        self,
        program_name: str,
        total_targets: int,
        vulnerable: int,
        rce_confirmed: int,
        duration_seconds: float
    ) -> bool:
        """
        Send notification when scan completes.

        Args:
            program_name: Name of the program scanned
            total_targets: Total targets scanned
            vulnerable: Number of vulnerable targets
            rce_confirmed: Number of RCE confirmed
            duration_seconds: Scan duration in seconds
        """
        if rce_confirmed > 0:
            title = f"🎯 Scan Complete - {rce_confirmed} RCE CONFIRMED!"
            color = 0xFF0000  # Red
        elif vulnerable > 0:
            title = f"⚠️ Scan Complete - {vulnerable} Potentially Vulnerable"
            color = 0xFFA500  # Orange
        else:
            title = f"✅ Scan Complete - No Vulnerabilities"
            color = 0x00FF00  # Green

        duration_str = f"{int(duration_seconds // 60)}m {int(duration_seconds % 60)}s"

        message = f"**Program:** {program_name}\n**Duration:** {duration_str}"

        fields = {
            "Total Targets": total_targets,
            "Vulnerable": vulnerable,
            "RCE Confirmed": rce_confirmed
        }

        return self.send(title, message, color=color, fields=fields)

    def get_stats(self) -> Dict[str, Any]:
        """Get notification statistics."""
        return {
            "enabled": self.enabled,
            "webhook_type": self.webhook_type,
            "sent": self.notifications_sent,
            "failed": self.notifications_failed
        }
