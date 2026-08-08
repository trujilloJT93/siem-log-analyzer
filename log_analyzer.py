#!/usr/bin/env python3
"""
SIEM Lite - Analizador de Logs de Seguridad y Detección de Intrusión
Desarrollado para análisis de eventos SSH, detección de Fuerza Bruta y alineación GRC.
"""

import re
import json
from datetime import datetime

# Registros de prueba (/var/log/auth.log)
SAMPLE_LOGS = """
Aug 08 10:14:01 server sshd[1024]: Failed password for root from 192.168.1.100 port 22 ssh2
Aug 08 10:14:03 server sshd[1024]: Failed password for root from 192.168.1.100 port 22 ssh2
Aug 08 10:14:05 server sshd[1024]: Failed password for admin from 192.168.1.100 port 22 ssh2
Aug 08 10:14:08 server sshd[1024]: Failed password for invalid user dev from 192.168.1.100 port 22 ssh2
Aug 08 10:15:12 server sshd[1025]: Accepted password for admin from 10.0.0.5 port 22 ssh2
Aug 08 10:16:40 server sudo: operator : TTY=pts/1 ; PWD=/home/operator ; USER=root ; COMMAND=/bin/bash
"""

class LogAnalyzer:
    def __init__(self, threshold=3):
        self.threshold = threshold
        self.failed_attempts = {}
        self.alerts = []

    def analyze_log_line(self, line):
        failed_pattern = r"Failed password for (invalid user )?(\w+) from ([\d\.]+) port (\d+)"
        match = re.search(failed_pattern, line)

        if match:
            user = match.group(2)
            ip = match.group(3)

            if ip not in self.failed_attempts:
                self.failed_attempts[ip] = {"count": 0, "users_targeted": set()}
            
            self.failed_attempts[ip]["count"] += 1
            self.failed_attempts[ip]["users_targeted"].add(user)

    def generate_security_report(self):
        print("\n" + "="*60)
        print(" 🛡️  SIEM LITE - REPORTE DE ANÁLISIS DE SEGURIDAD")
        print("="*60)
        
        for ip, data in self.failed_attempts.items():
            count = data["count"]
            users = list(data["users_targeted"])
            
            if count >= self.threshold:
                alert = {
                    "timestamp": datetime.now().isoformat(),
                    "severity": "HIGH",
                    "ip_origen": ip,
                    "event_type": "Brute Force Attack Detected",
                    "total_failed_attempts": count,
                    "targeted_users": users,
                    "iso_27001_control": "A.8.16 - Monitoreo de actividades",
                    "action_recommended": "Bloquear IP mediante iptables / fail2ban"
                }
                self.alerts.append(alert)
                
                print(f"\n🚨 [ALERTA DE SEGURIDAD HIGH] IP: {ip}")
                print(f"   - Intentos fallidos: {count}")
                print(f"   - Usuarios objetivo: {', '.join(users)}")
                print(f"   - Control ISO 27001: {alert['iso_27001_control']}")
                print(f"   - Acción: {alert['action_recommended']}")

        with open("security_report.json", "w") as f:
            json.dump(self.alerts, f, indent=4)
            
        print("\n" + "-"*60)
        print("✅ Reporte exportado exitosamente a 'security_report.json'")
        print("-"*60 + "\n")

def main():
    analyzer = LogAnalyzer(threshold=3)
    
    print("Analizando registros de autenticación del sistema...")
    for line in SAMPLE_LOGS.strip().split("\n"):
        analyzer.analyze_log_line(line)
        
    analyzer.generate_security_report()

if __name__ == "__main__":
    main()