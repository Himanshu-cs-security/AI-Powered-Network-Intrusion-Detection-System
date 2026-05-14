# AI-Powered Network Intrusion Detection System (AI-NIDS)

A professional, industry-grade Network Intrusion Detection System featuring real-time packet capture, machine learning-based anomaly detection, and a live metrics dashboard.

## 🌟 Features

- **🧠 Ensemble ML Engine**: Combines Random Forest (supervised) for known attack classification and Isolation Forest (unsupervised) for zero-day anomaly detection.
- **📡 Real-Time Packet Sniffing**: Uses Scapy with BPF filter support for live traffic analysis.
- **🛡️ Threat Intelligence**: Implements a rules-engine with IP reputation blocklists and heuristic attack signatures (Port Scan, SYN Flood, XMAS Scan).
- **📊 Live Dashboard**: Flask and Socket.IO-powered frontend with real-time Chart.js tracking, severity distribution, and a live alert feed.
- **🚨 Alert Management**: Filter, export (CSV), and acknowledge critical alerts.
- **📦 Container Ready**: Includes a Dockerfile for easy deployment.

---

## 🏗️ Architecture

1. **Scapy Packet Sniffer**: Captures live traffic or generates synthetic traffic (Demo Mode).
2. **Feature Extraction**: Converts packet headers into a 20-dimensional numerical feature vector.
3. **Detection Pipeline**:
    - Queries stateful rule-engine for known threat patterns.
    - Scales features and queries ML models.
    - Emits a unified alert score and label.
4. **Flask Web App & Socket.IO**: Manages user authentication, serves dashboard metrics over WebSocket, and handles API requests.

---

## 🚀 Quick Setup

1. **Clone & Virtual Environment**
   ```bash
   git clone https://github.com/yourusername/AI_NIDS_Project.git
   cd AI_NIDS_Project
   python -m venv venv
   source venv/bin/activate  # On Windows: venv\Scripts\activate
   pip install -r requirements.txt
   ```

2. **Environment Variables**
   ```bash
   cp .env.example .env
   # Edit .env with your preferred SECRET_KEY and credentials
   ```

3. **Train the ML Model**
   Generates a synthetic dataset and trains the RF + IF ensemble.
   ```bash
   python train_model.py
   ```

4. **Run the Server**
   ```bash
   python main.py
   ```

5. **Access the Dashboard**
   Open http://localhost:5000 in your browser.
   Default credentials: **admin** / **admin123**

---

## ⚙️ Running in Live Mode

By default, the application runs in **Demo Mode**, generating synthetic realistic network traffic. This requires no elevated privileges.

To perform actual packet sniffing on your network interface (requires Administrator/root privileges):
```bash
sudo python main.py --live --interface eth0
```
On Windows, run the command prompt as Administrator and ensure Npcap/WinPcap is installed.

---

## 📋 Docker Deployment

```bash
docker build -t ai-nids .
docker run -d -p 5000:5000 --name nids-server ai-nids
```

---

## 🛠️ Technology Stack

- **Backend**: Python 3, Flask, SQLAlchemy, Scapy
- **Machine Learning**: Scikit-Learn, NumPy, pandas
- **Frontend**: HTML5, Vanilla CSS (Premium Dark Mode), Javascript, Chart.js
- **Real-Time**: Flask-SocketIO, Eventlet

---

## 📝 License
This project is for educational and resume-building purposes.
