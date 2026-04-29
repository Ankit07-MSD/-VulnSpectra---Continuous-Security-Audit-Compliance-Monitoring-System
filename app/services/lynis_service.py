import os
import re
import shutil
import subprocess


class LynisService:
    SCORE_PATTERN = re.compile(r"hardening index\s*:\s*(\d+)", re.IGNORECASE)

    def audit(self):
        command = self._build_command()
        if command is None:
            return self._fallback_result("Lynis is not installed or not present in PATH.")

        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                check=False,
                timeout=300,
            )
        except (subprocess.SubprocessError, OSError) as exc:
            return self._fallback_result(f"Unable to execute Lynis: {exc}")

        combined_output = "\n".join([completed.stdout, completed.stderr]).strip()
        warnings = self._extract_lines(combined_output, ["warning", "warnings"])
        suggestions = self._extract_lines(combined_output, ["suggestion", "suggestions"])
        score = self._extract_score(combined_output)

        return {
            "warnings": warnings,
            "suggestions": suggestions,
            "security_score": score,
            "raw_output": combined_output,
            "tool_status": "ok" if completed.returncode in (0, 1) else "warning",
            "summary": "Lynis audit completed." if combined_output else "Lynis completed with limited output.",
        }

    def _fallback_result(self, reason):
        return {
            "warnings": [reason],
            "suggestions": [
                "Install Lynis and re-run the scan for a full host security assessment.",
                "Review firewall, SSH, password, and patching configuration manually.",
            ],
            "security_score": 40,
            "raw_output": reason,
            "tool_status": "fallback",
            "summary": reason,
        }

    @staticmethod
    def _extract_lines(output, keywords):
        items = []
        for line in output.splitlines():
            lowered = line.lower()
            if any(keyword in lowered for keyword in keywords):
                cleaned = line.strip(" -*\t")
                if cleaned:
                    items.append(cleaned)
        return items[:10]

    def _extract_score(self, output):
        match = self.SCORE_PATTERN.search(output)
        return int(match.group(1)) if match else 50

    def _build_command(self):
        if os.name == "nt":
            if shutil.which("wsl") is None:
                return None
            distro = os.environ.get("VULNSPECTRA_WSL_DISTRO", "Ubuntu")
            return ["wsl", "-d", distro, "-u", "root", "lynis", "audit", "system", "--quick"]

        if shutil.which("lynis") is None:
            return None
        return ["lynis", "audit", "system", "--quick"]
