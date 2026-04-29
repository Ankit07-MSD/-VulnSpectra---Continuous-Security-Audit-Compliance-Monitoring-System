function buildGauge(ctx, value) {
    return new Chart(ctx, {
        type: "doughnut",
        data: {
            labels: ["Risk", "Remaining"],
            datasets: [{
                data: [value, 100 - value],
                backgroundColor: ["#ff5d5d", "rgba(255,255,255,0.08)"],
                borderWidth: 0,
                cutout: "78%"
            }]
        },
        options: {
            plugins: { legend: { display: false } },
            rotation: -90,
            circumference: 180
        }
    });
}

function buildPie(ctx, passed, failed) {
    return new Chart(ctx, {
        type: "pie",
        data: {
            labels: ["Passed", "Failed"],
            datasets: [{ data: [passed, failed], backgroundColor: ["#3ddc97", "#ff6b6b"] }]
        },
        options: { plugins: { legend: { labels: { color: "#edf5ff" } } } }
    });
}

function buildBar(ctx, counts) {
    return new Chart(ctx, {
        type: "bar",
        data: {
            labels: ["Critical", "High", "Medium", "Low"],
            datasets: [{
                data: [counts.Critical || 0, counts.High || 0, counts.Medium || 0, counts.Low || 0],
                backgroundColor: ["#ff6b6b", "#ff9f43", "#ffd166", "#3ddc97"],
                borderRadius: 8
            }]
        },
        options: {
            scales: {
                y: { beginAtZero: true, ticks: { color: "#edf5ff" }, grid: { color: "rgba(255,255,255,0.08)" } },
                x: { ticks: { color: "#edf5ff" }, grid: { display: false } }
            },
            plugins: { legend: { display: false } }
        }
    });
}

document.addEventListener("DOMContentLoaded", () => {
    const payload = document.getElementById("dashboard-data");
    if (!payload) return;

    const dashboard = JSON.parse(payload.textContent);
    const vulnerabilityCounts = { Critical: 0, High: 0, Medium: 0, Low: 0 };
    dashboard.vulnerabilities.forEach((item) => {
        vulnerabilityCounts[item.severity] = (vulnerabilityCounts[item.severity] || 0) + 1;
    });

    const passed = dashboard.compliance.filter((item) => item.status === "pass").length;
    const failed = dashboard.compliance.length - passed;

    buildGauge(document.getElementById("riskGauge"), dashboard.scan.score || 0);
    buildPie(document.getElementById("compliancePie"), passed, failed);
    buildBar(document.getElementById("vulnerabilityBar"), vulnerabilityCounts);
});
