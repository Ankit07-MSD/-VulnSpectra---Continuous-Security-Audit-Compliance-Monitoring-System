class ComplianceService:
    def evaluate(self, nmap_result, lynis_result):
        open_ports = {
            port["port"]
            for device in nmap_result.get("devices", [])
            for port in device.get("ports", [])
            if port.get("status") == "open"
        }
        audit_text = " ".join(lynis_result.get("warnings", []) + lynis_result.get("suggestions", [])).lower()

        checks = [
            self._rule("ISO 27001", "Firewall enabled", "pass" if "firewall" not in audit_text else "fail",
                       "Firewall should be active and restrictive on exposed services."),
            self._rule("CIS Benchmarks", "Secure SSH configuration", "fail" if 22 in open_ports else "pass",
                       "Limit SSH exposure and enforce hardening."),
            self._rule("OWASP Top 10", "Secure port usage", "fail" if any(port in open_ports for port in {21, 23, 80}) else "pass",
                       "Avoid insecure legacy or unencrypted services."),
            self._rule("ISO 27001", "Strong password policy", "pass" if "password" not in audit_text else "fail",
                       "Password policy warnings reduce compliance."),
            self._rule("CIS Benchmarks", "Unused services disabled", "fail" if len(open_ports) > 6 else "pass",
                       "Too many open services may indicate unused services are still enabled."),
        ]

        passed = sum(1 for check in checks if check["status"] == "pass")
        percentage = round((passed / len(checks)) * 100, 2) if checks else 0.0

        return {
            "checks": checks,
            "percentage": percentage,
            "status": "Compliant" if percentage >= 80 else "Needs Attention",
            "violations": [check for check in checks if check["status"] == "fail"],
        }

    @staticmethod
    def _rule(framework, rule_name, status, details):
        return {
            "framework": framework,
            "rule_name": rule_name,
            "status": status,
            "details": details,
        }
