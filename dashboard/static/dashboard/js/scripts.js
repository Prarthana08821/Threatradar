document.addEventListener("DOMContentLoaded", function () {
  // ======== DOM Elements ========
  const chartEl = document.getElementById('trafficChart');
  const mapEl = document.getElementById('mapContainer');
  const tableBody = document.querySelector('#trafficTable tbody');
  const activeThreatsList = document.getElementById('activeThreatsList');
  const totalPacketsEl = document.querySelector('#totalPackets');
  const suspiciousAlertsEl = document.querySelector('#suspiciousAlerts');
  const topCountryEl = document.querySelector('#topCountry');
  const mostUsedAppEl = document.querySelector('#mostUsedApp');
  const flaggedBytesEl = document.getElementById('flaggedBytes'); 
  const apiDataEl = document.getElementById('apiData');

  // ======== Chart Setup ========
  let trafficChart = null;
  if (chartEl) {
    const ctx = chartEl.getContext('2d');
    trafficChart = new Chart(ctx, {
      type: 'line',
      data: {
        labels: [],
        datasets: [
          { label: 'Total Bytes', data: [], borderColor: '#007bff', backgroundColor: 'rgba(0,123,255,0.2)', borderWidth: 2, fill: true, tension: 0.3 },
          { label: 'Flagged Bytes', data: [], borderColor: '#dc3545', backgroundColor: 'rgba(220,53,69,0.2)', borderWidth: 2, fill: true, tension: 0.3 }
        ]
      },
      options: {
        responsive: true,
        scales: { y: { beginAtZero: true } },
        plugins: { legend: { display: true } }
      }
    });
  }

  // ======== Map Setup ========
  let map = null;
  let markers = [];
  if (mapEl) {
    map = L.map('mapContainer').setView([20, 0], 2);
    L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', {}).addTo(map);
  }

  // ======== Config ========
  const trustedCountries = ["USA", "India", "Germany", "France", "Japan", "Canada"];
  const riskyProtocols = ["FTP", "Telnet"];
  const countries = ["USA","India","Germany","France","Japan","Canada","Brazil","UK","China","Russia","Australia","Italy","Spain","South Korea","Mexico"];
  const apps = ["YouTube", "Instagram", "Netflix", "WhatsApp", "Zoom", "Spotify"];
  let recentSources = {};

  // ======== Live IP Data ========
  let realIP = "";
  let realCountry = "Unknown";
  let realLat = 20, realLon = 0;

  async function fetchLiveData() {
    try {
      const res = await fetch('/api/live-ip/');
      const data = await res.json();
      if (!data.error) {
        realIP = data.query || "";
        realCountry = data.country || "Unknown";
        realLat = data.lat || 20;
        realLon = data.lon || 0;
        if (apiDataEl) {
          apiDataEl.innerHTML = `
            <b>IP:</b> ${realIP} <br>
            <b>City:</b> ${data.city || ""}, ${realCountry} <br>
            <b>ISP:</b> ${data.isp || ""} <br>
            <b>Org:</b> ${data.org || ""} <br>
            <b>Timezone:</b> ${data.timezone || "N/A"}
          `;
        }
      }
    } catch (e) {
      if (apiDataEl) apiDataEl.innerText = "Error: " + e;
      console.error("Live IP fetch error:", e);
    }
  }

  // ======== Map Data ========
  async function fetchMapData() {
    try {
      const res = await fetch('/api/map-data/');
      const data = await res.json();
      if (!map) return;

      // Clear previous markers
      markers.forEach(m => map.removeLayer(m));
      markers = [];

      data.forEach(pt => {
        if (pt.lat && pt.lon) {
          const color = pt.flagged_bytes/pt.total_bytes > 0.5 ? 'red' : (pt.flagged_bytes/pt.total_bytes > 0.2 ? 'yellow' : 'green');
          const radius = Math.max(5, Math.min(15, (pt.total_bytes || 0)/50000));
          const marker = L.circleMarker([pt.lat, pt.lon], { color, radius, fillOpacity: 0.8 })
            .addTo(map)
            .bindPopup(`
              <b>IP:</b> ${pt.ip || "N/A"}<br>
              <b>Country:</b> ${pt.country}<br>
              <b>Total Bytes:</b> ${pt.total_bytes}<br>
              <b>Flagged Bytes:</b> ${pt.flagged_bytes || 0}
            `);
          markers.push(marker);
        }
      });
    } catch(e) {
      console.error("Map fetch error:", e);
    }
  }

  // ======== Traffic Generation ========
  function generateTraffic() {
    const traffic = [];
    for (let i=0;i<8;i++) {
      traffic.push({
        source: realIP || `192.168.0.${Math.floor(Math.random()*100 + 1)}`,
        destination: `${Math.floor(Math.random()*255)}.${Math.floor(Math.random()*255)}.${Math.floor(Math.random()*255)}.${Math.floor(Math.random()*255)}`,
        country: realCountry !== "Unknown" ? realCountry : countries[Math.floor(Math.random()*countries.length)],
        bytes: Math.floor(Math.random()*50000 + 1000),
        protocol: ["HTTP","HTTPS","FTP","SSH","Telnet"][Math.floor(Math.random()*5)],
        app: apps[Math.floor(Math.random()*apps.length)],
        timestamp: new Date().toLocaleTimeString()
      });
    }
    return traffic;
  }

  // ======== Threat Detection ========
  function detectThreats(traffic) {
    const threats = [];
    traffic.forEach(t => {
      let flagged=false, reason="";
      if (t.bytes>40000) { flagged=true; reason="High Data Volume"; }
      if (!trustedCountries.includes(t.country)) { flagged=true; reason="Untrusted Country"; }
      if (riskyProtocols.includes(t.protocol)) { flagged=true; reason="Risky Protocol"; }

      recentSources[t.source] = (recentSources[t.source] || 0) + 1;
      if (recentSources[t.source]>2) { flagged=true; reason="Repeated Attempts"; }

      if (flagged) threats.push({...t, reason});
    });

    for (let key in recentSources) { recentSources[key]--; if (recentSources[key]<=0) delete recentSources[key]; }
    return threats;
  }

  // ======== Render Threats ========
  function renderThreats(threats) {
    if (!activeThreatsList) return;
    activeThreatsList.innerHTML = "";
    if (threats.length===0) {
      activeThreatsList.innerHTML='<li class="threat-item">✅ No active threats detected</li>';
      return;
    }
    threats.forEach(t => {
      const li = document.createElement('li');
      li.classList.add('threat-item');
      li.innerHTML = `<div><strong>IP:</strong> ${t.source}</div>
        <div><strong>Country:</strong> ${t.country} | ${t.bytes.toLocaleString()} bytes</div>
        <div><span class="badge bg-danger badge-severity">${t.reason}</span></div>`;
      activeThreatsList.appendChild(li);
    });
  }

  // ======== Update Metrics ========
  function updateMetrics(traffic, threats) {
    if (!totalPacketsEl) return;
    totalPacketsEl.textContent = traffic.reduce((sum,t)=>sum+t.bytes,0).toLocaleString();
    suspiciousAlertsEl.textContent = threats.length;
    flaggedBytesEl.textContent = threats.reduce((sum,t)=>sum+t.bytes,0).toLocaleString();

    const countryCount = traffic.reduce((acc,t)=>{ acc[t.country]=(acc[t.country]||0)+1; return acc; }, {});
    topCountryEl.textContent = Object.keys(countryCount).sort((a,b)=>countryCount[b]-countryCount[a])[0] || "—";

    const appCount = traffic.reduce((acc,t)=>{ acc[t.app]=(acc[t.app]||0)+1; return acc; }, {});
    mostUsedAppEl.textContent = Object.keys(appCount).sort((a,b)=>appCount[b]-appCount[a])[0] || "—";
  }

  // ======== Backend Fetch ========
  async function fetchBackendThreats() {
    try {
      const res = await fetch('/api/threats/');
      const data = await res.json();
      if (data.threats) renderThreats(data.threats);
    } catch(e){ console.error("Backend threats fetch error:", e); }
  }

  async function fetchTrafficStats() {
    try {
      const res = await fetch('/api/stats/');
      const data = await res.json();
      if (trafficChart && data.stats) {
        trafficChart.data.labels = Object.keys(data.stats);
        trafficChart.data.datasets[0].data = Object.values(data.stats).map(s=>s.bytes);
        trafficChart.update();
      }
    } catch(e){ console.error("Traffic stats fetch error:", e); }
  }

  // ======== Main Update Loop ========
  function updatePage() {
    const traffic = generateTraffic();
    const threats = detectThreats(traffic);

    // Update Chart
    if (trafficChart) {
      trafficChart.data.labels.push(new Date().toLocaleTimeString());
      trafficChart.data.datasets[0].data.push(traffic.reduce((sum,t)=>sum+t.bytes,0));
      trafficChart.data.datasets[1].data.push(threats.reduce((sum,t)=>sum+t.bytes,0));
      if (trafficChart.data.labels.length>10) {
        trafficChart.data.labels.shift();
        trafficChart.data.datasets.forEach(ds=>ds.data.shift());
      }
      trafficChart.update();
    }

    // Update Table
    if (tableBody) {
      tableBody.innerHTML="";
      traffic.forEach(t=>{
        const isThreat = threats.find(x=>x.source===t.source);
        tableBody.innerHTML+=`<tr ${isThreat?'class="table-danger"':''}>
          <td>${t.source}</td><td>${t.destination}</td><td>${t.country}</td><td>${t.bytes}</td><td>${t.protocol}</td><td>${t.timestamp}</td>
        </tr>`;
      });
    }

    renderThreats(threats);
    updateMetrics(traffic, threats);
  }

  // ======== Initialize ========
  fetchLiveData();
  fetchMapData();
  fetchBackendThreats();
  fetchTrafficStats();
  updatePage();

  // Repeat intervals
  setInterval(updatePage, 3000);
  setInterval(fetchLiveData, 60000);
  setInterval(fetchMapData, 5000);
  setInterval(fetchBackendThreats, 5000);
  setInterval(fetchTrafficStats, 5000);
});
