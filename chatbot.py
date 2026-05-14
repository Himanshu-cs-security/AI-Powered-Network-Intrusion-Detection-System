"""
chatbot.py — NetGuard NIDS Expert Assistant
Provides local, rule-based conversational guidance to users.
"""

import re
import random

class NetGuardAssistant:
    def __init__(self):
        self.greetings = ["Hello! I'm your NetGuard AI Assistant. How can I help you secure your network today?", "Hi there. Need help analyzing an alert or configuring NetGuard?"]
        self.rules = {
            r"(?i)\b(syn flood|syn)\b": [
                "A SYN Flood is a denial-of-service attack where an attacker rapidly initiates a connection to a server without finalizing the connection. You can mitigate this by adjusting the 'syn_flood_threshold' in Settings.",
                "I detected you asking about SYN Floods. These are volumetric attacks. I recommend keeping an eye on the Dashboard's live traffic graph when simulating this."
            ],
            r"(?i)\b(port scan|scan)\b": [
                "A Port Scan is often a reconnaissance phase where an attacker looks for open doors. Our Intelligence Engine catches these if they exceed the Threshold in Settings.",
            ],
            r"(?i)\b(botnet|c2|command and control)\b": [
                "Botnet C2 (Command and Control) traffic implies an infected machine on your network is communicating with a malicious server, often over DNS (UDP 53) or HTTPS. NetGuard detects these via known bad IP heuristics."
            ],
            r"(?i)\b(exfiltration|data leak)\b": [
                "Data Exfiltration involves an attacker transferring data from your computer. We detect anomalous large outbound packets (e.g., > 4000 bytes). If you see these alerts, investigate the source IP immediately!"
            ],
            r"(?i)\b(dashboard|charts|metrics)\b": [
                "The dashboard gives you a real-time view of network packets crossing your interface, protocol breakdown (TCP/UDP/ICMP), and recent alerts. It updates every second!"
            ],
            r"(?i)\b(settings|configure)\b": [
                "In Settings, you can configure thresholds for Isolation Forest anomalies, Random Forest confidence, and rate-limits for specific attack heuristics."
            ],
            r"(?i)\b(how to use|help|guide)\b": [
                "Welcome to NetGuard! You can:\n1. Go to the Dashboard to monitor live traffic.\n2. Use the 'Live Attack Simulator' to inject threat traffic and see NIDS in action.\n3. Check Alerts to view caught anomalies.\n4. Tune thresholds in Settings."
            ],
            r"(?i)\b(ai|model|random forest|isolation forest)\b": [
                "NetGuard uses an ensemble of Random Forest (Supervised) and Isolation Forest (Unsupervised) models to detect novel anomalies and classify known threats."
            ]
        }
        self.default_responses = [
            "I'm an expert in NetGuard and Network Security. Could you clarify your question? Try asking about 'SYN Flood', 'Port Scans', or 'How to use the Dashboard'.",
            "Interesting. Can you specify if you are looking for help with an attack type or a dashboard feature?",
            "As the NetGuard Assistant, I'm here to help you understand your network traffic. Tell me more about what you're investigating."
        ]

    def get_response(self, message: str) -> str:
        if not message:
            return random.choice(self.greetings)
            
        for pattern, responses in self.rules.items():
            if re.search(pattern, message):
                return random.choice(responses)
                
        return random.choice(self.default_responses)

assistant = NetGuardAssistant()
