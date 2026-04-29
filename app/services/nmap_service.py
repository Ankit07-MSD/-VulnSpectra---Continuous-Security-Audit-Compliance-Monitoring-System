import shutil
import socket

try:
    import nmap
except ImportError:  # pragma: no cover
    nmap = None


class NmapService:
    def scan(self, target):
        if nmap is None or shutil.which("nmap") is None:
            return self._fallback_result(target, "Nmap binary or python-nmap library not available.")

        scanner = nmap.PortScanner()
        scanner.scan(hosts=target, arguments="-sV -Pn")

        devices = []
        for host in scanner.all_hosts():
            host_entry = {"ip": host, "hostname": scanner[host].hostname(), "ports": []}
            for protocol in scanner[host].all_protocols():
                for port in sorted(scanner[host][protocol].keys()):
                    port_data = scanner[host][protocol][port]
                    host_entry["ports"].append(
                        {
                            "port": port,
                            "service": port_data.get("name", "unknown"),
                            "status": port_data.get("state", "unknown"),
                            "product": port_data.get("product", ""),
                            "version": port_data.get("version", ""),
                        }
                    )
            devices.append(host_entry)

        if not devices:
            return self._fallback_result(target, "No hosts discovered by Nmap.")

        return {
            "target": target,
            "devices": devices,
            "summary": f"Scanned {len(devices)} host(s) with Nmap.",
            "tool_status": "ok",
        }

    def _fallback_result(self, target, reason):
        return {
            "target": target,
            "devices": [{"ip": self._best_effort_ip(), "hostname": socket.gethostname(), "ports": []}],
            "summary": reason,
            "tool_status": "fallback",
        }

    @staticmethod
    def _best_effort_ip():
        try:
            return socket.gethostbyname(socket.gethostname())
        except socket.error:
            return "127.0.0.1"
