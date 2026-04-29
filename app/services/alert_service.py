import smtplib
from email.message import EmailMessage


class AlertService:
    def __init__(self, config):
        self.config = config

    def maybe_send_alert(self, risk_result, vulnerabilities, compliance_result):
        reasons = []
        if risk_result["score"] >= self.config["RISK_ALERT_THRESHOLD"]:
            reasons.append(f"Risk score exceeded threshold: {risk_result['score']}")
        if any(item["severity"] == "Critical" for item in vulnerabilities.get("items", [])):
            reasons.append("Critical vulnerability detected")
        if compliance_result.get("violations"):
            reasons.append("Compliance violations found")

        if not reasons:
            return {"sent": False, "reason": "No alert conditions met."}
        if not self.config["EMAIL_ENABLED"]:
            return {"sent": False, "reason": "Email disabled in config.", "alerts": reasons}

        message = EmailMessage()
        message["Subject"] = "VulnSpectra Security Alert"
        message["From"] = self.config["ALERT_SENDER"]
        message["To"] = self.config["ALERT_RECIPIENT"]
        message.set_content("\n".join(reasons))

        try:
            with smtplib.SMTP(self.config["SMTP_HOST"], self.config["SMTP_PORT"]) as smtp:
                smtp.starttls()
                smtp.login(self.config["SMTP_USERNAME"], self.config["SMTP_PASSWORD"])
                smtp.send_message(message)
        except OSError as exc:
            return {"sent": False, "reason": f"SMTP failed: {exc}", "alerts": reasons}

        return {"sent": True, "reason": "Alert email sent successfully.", "alerts": reasons}
