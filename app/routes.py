from pathlib import Path

from flask import flash, jsonify, redirect, render_template, request, send_file, url_for

from app.services.orchestrator_service import ScanOrchestrator


def register_routes(app):
    orchestrator = ScanOrchestrator(app.config)

    @app.route("/")
    def index():
        dashboard = orchestrator.dashboard_data()
        return render_template("dashboard.html", dashboard=dashboard, default_target=app.config["DEFAULT_SCAN_TARGET"])

    @app.route("/scan", methods=["POST"])
    def scan():
        target = request.form.get("target") or app.config["DEFAULT_SCAN_TARGET"]
        result = orchestrator.run_full_scan(target)
        flash(f"Scan #{result['scan_id']} completed for {target}.", "success")
        return redirect(url_for("index"))

    @app.route("/api/dashboard")
    def api_dashboard():
        return jsonify(orchestrator.dashboard_data() or {})

    @app.route("/report/latest")
    def latest_report():
        dashboard = orchestrator.dashboard_data()
        if not dashboard:
            flash("No report available yet. Run a scan first.", "warning")
            return redirect(url_for("index"))

        report_path = Path(app.config["REPORTS_DIR"]) / f"vulnspectra_report_{dashboard['scan']['id']}.pdf"
        if not report_path.exists():
            flash("Latest report file was not found.", "danger")
            return redirect(url_for("index"))

        return send_file(report_path, as_attachment=True)
