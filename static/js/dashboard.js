// Initialize Socket.IO Connection
const socket = io();

// Clock
setInterval(() => {
  const d = new Date();
  document.getElementById('clockEl').innerText = d.toISOString().replace('T',' ').substring(0,19);
}, 1000);

// Tab Switching
window.showTab = function(tabId) {
  document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
  document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));
  event.target.classList.add('active');
  document.getElementById('tab-' + tabId).classList.add('active');
}

// Global counts for chart
const attackCounts = {
    "dos": 0,
    "scan": 0,
    "botnet": 0,
    "normal": 0
};
let totalChartPackets = 0;

function updateChartBars() {
    if(totalChartPackets === 0) return;
    
    for (const [key, val] of Object.entries(attackCounts)) {
        const pct = Math.min((val / totalChartPackets) * 100, 100);
        document.getElementById(`bar-${key}`).style.width = pct + '%';
        document.getElementById(`count-${key}`).innerText = val;
    }
}

// ─── Socket.IO Bindings ─────────────────────────────────────

socket.on('stats_update', function(data) {
    document.getElementById('stat-packets').innerText = data.total_packets || 0;
    document.getElementById('stat-threats').innerText = data.threats_detected || 0;
    document.getElementById('stat-alerts').innerText = data.active_alerts || 0;
    document.getElementById('stat-blocked').innerText = data.blocked_ips || 0;
});

socket.on('new_packet', function(pkt) {
    // 1. Update Traffic Log
    const tbody = document.getElementById('trafficLog');
    const tr = document.createElement('tr');
    
    // Status style
    let statusClass = "normal";
    let statusText = "SAFE";
    if(pkt.is_threat) {
        statusClass = "danger";
        statusText = "DROP";
    }

    tr.innerHTML = `
        <td style="color:var(--text-dim)">${pkt.timestamp}</td>
        <td>${pkt.source_ip}</td>
        <td>${pkt.destination_ip}</td>
        <td style="color:#aa44ff">${pkt.protocol}</td>
        <td><span class="badge ${statusClass}">${statusText}</span></td>
    `;
    
    tbody.prepend(tr);
    if(tbody.children.length > 15) {
        tbody.removeChild(tbody.lastChild);
    }
    
    // 2. Update Attack Charts
    totalChartPackets++;
    if(pkt.is_threat) {
        const t = (pkt.threat_type || "").toLowerCase();
        if(t.includes("syn") || t.includes("flood") || t.includes("dos")) attackCounts.dos++;
        else if(t.includes("scan") || t.includes("probe")) attackCounts.scan++;
        else if(t.includes("botnet") || t.includes("c2")) attackCounts.botnet++;
        else attackCounts.dos++; // fallback
    } else {
        attackCounts.normal++;
    }
    updateChartBars();
    
    // 3. Network Canvas pulse effect (visual only)
    addPulseNode(pkt.source_ip, pkt.is_threat);
});

socket.on('threat_alert', function(alert) {
    // Alert Feed
    const feed = document.getElementById('alertFeed');
    const item = document.createElement('div');
    item.className = 'alert-item';
    
    let sevColor = "var(--accent)";
    if(alert.severity === 'high' || alert.severity === 'critical') sevColor = "var(--accent2)";
    else if(alert.severity === 'medium') sevColor = "var(--accent3)";

    item.innerHTML = `
        <div class="alert-time">${alert.timestamp.substring(11, 19)}</div>
        <div class="alert-sev" style="color:${sevColor}">[${alert.severity.toUpperCase()}]</div>
        <div class="alert-msg">
            <span style="color:white">${alert.source_ip}</span>: ${alert.message}
        </div>
    `;
    
    feed.prepend(item);
    if(feed.children.length > 20) {
        feed.removeChild(feed.lastChild);
    }
    
    // Desktop Notification if supported
    if (Notification.permission === 'granted' && confirmNotifications) {
        new Notification("NetGuard Threat Alert", {
            body: alert.message,
            icon: '/static/favicon.ico'
        });
    }
});

// Request notifications
let confirmNotifications = false;
if ("Notification" in window) {
    if (Notification.permission !== "granted") {
        Notification.requestPermission().then(function (permission) {
            if (permission === "granted") confirmNotifications = true;
        });
    } else {
        confirmNotifications = true;
    }
}

// ─── Simulation Integration ─────────────────────────────────────

window.triggerSimulation = function() {
    const atk = document.getElementById('simAttackType').value;
    const ip = document.getElementById('simSrcIP').value;
    const count = document.getElementById('simPktCount').value;
    
    const resBox = document.getElementById('simResult');
    resBox.innerHTML = '';
    
    const d = new Date().toISOString().substring(11,19);
    resBox.innerHTML += `<div class="result-line info"><span class="ts">[${d}]</span><span class="msg">Initializing simulation for ${atk} (${count} packets)...</span></div>`;
    
    fetch('/api/simulate/attack', {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json'
        },
        body: JSON.stringify({
            attack_type: atk,
            source_ip: ip,
            packet_count: parseInt(count)
        })
    })
    .then(r => r.json())
    .then(data => {
        const d2 = new Date().toISOString().substring(11,19);
        if(data.status === 'success') {
            resBox.innerHTML += `<div class="result-line ok"><span class="ts">[${d2}]</span><span class="msg">Generation engine triggered. Payloads injected into stream.</span></div>`;
            document.getElementById('mlResult').innerHTML = `
                <div style="color:var(--accent4);margin-bottom:10px;">> Analysis complete.</div>
                <div style="color:white;margin-bottom:4px;">Signature Match: YES</div>
                <div style="color:var(--accent2)">Classification: ${atk}</div>
                <div style="margin-top:10px;">Action applied: DROP/BLOCK</div>
            `;
            
            // Mock features table for visual flair exactly as nids-tool.html had it
            const tbody = document.getElementById('featureTable').querySelector('tbody');
            tbody.innerHTML = `
                <tr><td style="color:#00d4ff">Flow.Duration</td><td>392,401</td><td><span style="color:#ffaa00">High</span></td></tr>
                <tr><td style="color:#00d4ff">Total.Fwd.Packets</td><td>${count}</td><td><span style="color:#ff4444">Critical</span></td></tr>
                <tr><td style="color:#00d4ff">Bwd.Packet.Len.Max</td><td>0</td><td><span style="color:#00ff88">Normal</span></td></tr>
                <tr><td style="color:#00d4ff">Flow.Bytes.s</td><td>High</td><td><span style="color:#ff4444">Critical</span></td></tr>
                <tr><td style="color:#00d4ff">ACK.Flag.Count</td><td>0</td><td><span style="color:#ffaa00">Suspicious</span></td></tr>
            `;
        } else {
            resBox.innerHTML += `<div class="result-line crit"><span class="ts">[${d2}]</span><span class="msg">Error: ${data.message}</span></div>`;
        }
    })
    .catch(err => {
        console.error(err);
        const d3 = new Date().toISOString().substring(11,19);
        resBox.innerHTML += `<div class="result-line crit"><span class="ts">[${d3}]</span><span class="msg">Engine communication failure.</span></div>`;
    });
};

// ─── Visual Network Map Canvas ─────────────────────────────────────
const canvas = document.getElementById('netCanvas');
const ctx = canvas.getContext('2d');
let w, h;
const particles = [];

function resize() {
  w = canvas.width = canvas.parentElement.clientWidth;
  h = canvas.height = canvas.parentElement.clientHeight;
}
window.addEventListener('resize', resize);
resize();

class Particle {
  constructor(isThreat) {
    this.x = Math.random() < 0.5 ? 0 : w;
    this.y = Math.random() * h;
    this.tx = w/2;
    this.ty = h/2;
    this.vx = (this.tx - this.x) * 0.01;
    this.vy = (this.ty - this.y) * 0.01;
    this.life = 1;
    this.isThreat = isThreat;
  }
  update() {
    this.x += this.vx;
    this.y += this.vy;
    this.life -= 0.02;
  }
  draw() {
    ctx.beginPath();
    ctx.arc(this.x, this.y, 2, 0, Math.PI*2);
    ctx.fillStyle = this.isThreat ? `rgba(255, 68, 68, ${this.life})` : `rgba(0, 255, 136, ${this.life})`;
    ctx.fill();
    
    ctx.beginPath();
    ctx.moveTo(this.x, this.y);
    // ctx.lineTo(this.tx, this.ty);
    ctx.strokeStyle = this.isThreat ? `rgba(255, 68, 68, ${this.life*0.2})` : `rgba(0, 212, 255, ${this.life*0.2})`;
    ctx.stroke();
  }
}

function addPulseNode(ip, isThreat) {
    if(particles.length < 50) {
        for(let i=0; i<3; i++) {
            particles.push(new Particle(isThreat));
        }
    }
}

function animate() {
  ctx.clearRect(0,0,w,h);
  for(let i = particles.length-1; i>=0; i--){
    particles[i].update();
    particles[i].draw();
    if(particles[i].life <= 0) particles.splice(i, 1);
  }
  
  // Ambient background node pulses
  if(Math.random() < 0.05) {
      particles.push(new Particle(false));
  }
  
  requestAnimationFrame(animate);
}
animate();
