class RiskService:
    SEVERITY_WEIGHTS = {"Critical": 20, "High": 12, "Medium": 7, "Low": 3}

    def calculate(self, vulnerabilities, compliance_result):
        score = 0
        for item in vulnerabilities.get("items", []):
            score += self.SEVERITY_WEIGHTS.get(item["severity"], 0)

        score += len(compliance_result.get("violations", [])) * 8
        score = min(score, 100)

        if score >= 80:
            level = "Critical"
        elif score >= 60:
            level = "High"
        elif score >= 30:
            level = "Medium"
        else:
            level = "Low"

        return {
            "score": score,
            "level": level,
            "factors": {
                "vulnerability_count": len(vulnerabilities.get("items", [])),
                "compliance_failures": len(compliance_result.get("violations", [])),
            },
        }
