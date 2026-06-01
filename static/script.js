document.addEventListener("DOMContentLoaded", function () {

    const alerts = [
        { device: "Traffic Signal A", threat: "Spoofing Attempt", risk: 85 },
        { device: "Sensor B", threat: "Repeated Login Failure", risk: 65 },
        { device: "Camera C", threat: "Malware Activity", risk: 92 }
    ];

    document.getElementById("totalAlerts").innerText = alerts.length;

    document.getElementById("highRisk").innerText =
        alerts.filter(a => a.risk > 80).length;

    let table = document.getElementById("alertTable");

    let rows = "";

    alerts.forEach(a => {
        rows += `
            <tr>
                <td>${a.device}</td>
                <td>${a.threat}</td>
                <td>${a.risk}</td>
            </tr>
        `;
    });

    table.innerHTML = rows;

    const ctx = document.getElementById("threatChart");

    new Chart(ctx, {
        type: "bar",
        data: {
            labels: alerts.map(a => a.device),
            datasets: [{
                label: "Risk Score",
                data: alerts.map(a => a.risk)
            }]
        }
    });

});