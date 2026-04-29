from app.services.alert_service import AlertService
from app.services.compliance_service import ComplianceService
from app.services.lynis_service import LynisService
from app.services.nmap_service import NmapService
from app.services.report_service import ReportService
from app.services.risk_service import RiskService
from app.services.storage_service import StorageService
from app.services.vulnerability_service import VulnerabilityService


class ScanOrchestrator:
    def __init__(self, config):
        self.config = config
        self.nmap_service = NmapService()
        self.lynis_service = LynisService()
        self.vulnerability_service = VulnerabilityService()
        self.compliance_service = ComplianceService()
        self.risk_service = RiskService()
        self.storage_service = StorageService(config["DATABASE_PATH"])
        self.report_service = ReportService(config["REPORTS_DIR"])
        self.alert_service = AlertService(config)

    def run_full_scan(self, target=None):
        target = target or self.config["DEFAULT_SCAN_TARGET"]
        nmap_result = self.nmap_service.scan(target)
        lynis_result = self.lynis_service.audit()
        vulnerabilities = self.vulnerability_service.analyze(nmap_result, lynis_result)
        compliance_result = self.compliance_service.evaluate(nmap_result, lynis_result)
        risk_result = self.risk_service.calculate(vulnerabilities, compliance_result)
        scan_id = self.storage_service.save_scan(
            target, nmap_result, lynis_result, vulnerabilities, compliance_result, risk_result
        )
        report_path = self.report_service.build_report(scan_id, target, vulnerabilities, compliance_result, risk_result)
        alert_result = self.alert_service.maybe_send_alert(risk_result, vulnerabilities, compliance_result)

        return {
            "scan_id": scan_id,
            "target": target,
            "nmap": nmap_result,
            "lynis": lynis_result,
            "vulnerabilities": vulnerabilities,
            "compliance": compliance_result,
            "risk": risk_result,
            "report_path": str(report_path),
            "alerts": alert_result,
        }

    def dashboard_data(self):
        return self.storage_service.latest_dashboard_data()
