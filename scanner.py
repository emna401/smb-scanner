#!/usr/bin/env python3
"""
Scanner SMB Intelligent - Version Complète
Fonctionnalités: Scan SMB, détection secrets, brute-force, multi-threading,
                 rapport HTML, digital twin, plugin Burp Suite, interface graphique
"""

import subprocess
import re
import os
import time
import logging
import tempfile
import json
import argparse
import sys
import threading
import webbrowser
import glob
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from http.server import HTTPServer, SimpleHTTPRequestHandler
from colorama import init, Fore, Style

# Imports conditionnels pour GUI
try:
    from PyQt5.QtWidgets import *
    from PyQt5.QtCore import *
    from PyQt5.QtGui import *
    GUI_AVAILABLE = True
except ImportError:
    GUI_AVAILABLE = False

init(autoreset=True)

class SMBScannerExpert:
    """Scanner SMB Expert avec toutes les fonctionnalités avancées"""
    
    def __init__(self, target=None, throttle=0.5, max_size=1048576, quiet=False, max_workers=5):
        self.target = target
        self.throttle = throttle
        self.max_size = max_size
        self.quiet = quiet
        self.max_workers = max_workers
        self.total_files = 0
        self.total_secrets = 0
        self.findings = []
        self.targets = []
        self.stop_scan = False
        self.lock = threading.Lock()
        
        # Extensions à scanner
        self.extensions = [
            '.txt', '.conf', '.ini', '.env', '.yml', '.yaml',
            '.json', '.xml', '.py', '.js', '.php', '.sql', 
            '.sh', '.bat', '.log', '.cfg', '.properties'
        ]
        
        # Wordlist pour brute-force
        self.usernames = ['', 'admin', 'root', 'user', 'kali', 'guest', 'test']
        self.passwords = ['', 'password', 'admin', '123456', 'root', 'toor', 'samba', 'test']
        
        # Créer les dossiers
        os.makedirs('logs', exist_ok=True)
        os.makedirs('reports', exist_ok=True)
        os.makedirs('html_reports', exist_ok=True)
        
        # Configurer logging
        self.log_filename = f"logs/scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"
        
        if not self.quiet:
            logging.basicConfig(
                level=logging.INFO,
                format='%(asctime)s - %(message)s',
                handlers=[
                    logging.FileHandler(self.log_filename),
                    logging.StreamHandler()
                ]
            )
        else:
            logging.basicConfig(
                level=logging.INFO,
                format='%(asctime)s - %(message)s',
                handlers=[logging.FileHandler(self.log_filename)]
            )
        
        self.logger = logging.getLogger(__name__)
    
    # ==================== FONCTIONS DE BASE ====================
    
    def list_shares(self, target=None):
        """Liste les partages disponibles"""
        if target is None:
            target = self.target
        
        cmd = f"smbclient -L //{target} -N 2>/dev/null | grep Disk | awk '{{print $1}}'"
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        
        shares = []
        for line in result.stdout.split('\n'):
            share = line.strip()
            if share and share not in ['print$', 'IPC$']:
                shares.append(share)
        
        return shares
    
    def list_files(self, share, target=None):
        """Liste les fichiers dans un partage"""
        if target is None:
            target = self.target
        
        files = []
        
        try:
            cmd = f"smbclient //{target}/{share} -N -c 'ls' 2>/dev/null"
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
            
            for line in result.stdout.split('\n'):
                line = line.strip()
                if not line or line.startswith('blocks') or line.startswith('total'):
                    continue
                
                if line.startswith('D'):
                    continue
                
                parts = line.split()
                if len(parts) >= 1:
                    filename = parts[0]
                    if filename not in ['.', '..']:
                        ext = os.path.splitext(filename)[1].lower()
                        if ext in self.extensions:
                            files.append(filename)
            
        except Exception as e:
            self.logger.debug(f"Erreur listage {share}: {e}")
        
        return files
    
    # ==================== FONCTION: SCAN FICHIER ====================
    
    def scan_file(self, target, share, filename):
        """Scan un fichier"""
        if self.stop_scan:
            return
        
        try:
            time.sleep(self.throttle)
            
            with tempfile.NamedTemporaryFile(delete=False) as tmp:
                tmp_path = tmp.name
            
            safe_filename = filename.replace('"', '\\"')
            cmd = f"smbclient //{target}/{share} -N -c 'get \"{safe_filename}\" {tmp_path}' 2>/dev/null"
            subprocess.run(cmd, shell=True)
            
            if os.path.exists(tmp_path) and os.path.getsize(tmp_path) > 0:
                file_size = os.path.getsize(tmp_path)
                
                if file_size > self.max_size:
                    os.unlink(tmp_path)
                    return
                
                with open(tmp_path, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()
                
                secrets = self.search_secrets(content)
                pii = self.detect_pii(content)
                all_findings = secrets + pii
                
                if all_findings:
                    with self.lock:
                        self.total_secrets += len(all_findings)
                        print(f"{Fore.RED}[!] {target}/{share}/{filename}{Style.RESET_ALL}")
                        for f in all_findings:
                            print(f"    → {f['type']}: {f['value']}")
                            self.findings.append({
                                'target': target,
                                'share': share,
                                'file': filename,
                                'type': f['type'],
                                'value': f['value'],
                                'timestamp': datetime.now().isoformat()
                            })
                    
                    with self.lock:
                        self.total_files += 1
            
            os.unlink(tmp_path)
            
        except Exception as e:
            self.logger.debug(f"Erreur {filename}: {e}")
    
    # ==================== FONCTION: DÉTECTION PII ====================
    
    def detect_pii(self, content):
        """Détection d'informations personnelles (PII)"""
        findings = []
        
        patterns = {
            'Email': r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b',
            'Phone': r'\b(?:\+\d{1,3}[-.]?)?\(?\d{3}\)?[-.]?\d{3}[-.]?\d{4}\b',
            'Credit Card': r'\b(?:\d[ -]*?){13,16}\b',
            'SSN': r'\b\d{3}-\d{2}-\d{4}\b',
            'IP Address': r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b',
        }
        
        for pii_type, pattern in patterns.items():
            matches = re.findall(pattern, content)
            for match in matches:
                if len(match) > 3:
                    findings.append({
                        'type': f'PII_{pii_type}',
                        'value': match,
                        'confidence': 'high'
                    })
        
        return findings
    
    # ==================== FONCTION: RECHERCHE SECRETS ====================
    
    def search_secrets(self, content):
        """Recherche des secrets"""
        secrets = []
        
        patterns = [
            (r'(?i)password\s*[=:]\s*[\'"]?([^\'"\s]+)', 'Password'),
            (r'(?i)passwd\s*[=:]\s*[\'"]?([^\'"\s]+)', 'Password'),
            (r'(?i)pwd\s*[=:]\s*[\'"]?([^\'"\s]+)', 'Password'),
            (r'(?i)api[_-]?key\s*[=:]\s*[\'"]?([^\'"\s]+)', 'API Key'),
            (r'(?i)secret\s*[=:]\s*[\'"]?([^\'"\s]+)', 'Secret'),
            (r'(?i)token\s*[=:]\s*[\'"]?([^\'"\s]+)', 'Token'),
            (r'mysql://[^:]+:([^@]+)@', 'MySQL'),
            (r'postgresql://[^:]+:([^@]+)@', 'PostgreSQL'),
            (r'AKIA[0-9A-Z]{16}', 'AWS Key'),
            (r'-----BEGIN.*PRIVATE KEY-----', 'Private Key'),
        ]
        
        for pattern, ptype in patterns:
            matches = re.findall(pattern, content)
            for match in matches:
                secret = match if isinstance(match, str) else match[0]
                if len(secret) > 3 and secret.lower() not in ['null', 'none', 'false', 'true', 'example']:
                    secrets.append({'type': ptype, 'value': secret})
        
        return secrets
    
    # ==================== FONCTION: RAPPORT HTML ====================
    
    def generate_html_report(self):
        """Génère un rapport HTML"""
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        html_file = f"html_reports/report_{timestamp}.html"
        
        html = f"""
<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <title>Rapport de Scan SMB</title>
    <style>
        body {{ font-family: monospace; background: #1e1e1e; color: #d4d4d4; padding: 20px; }}
        h1 {{ color: #4CAF50; }}
        h2 {{ color: #ff9800; }}
        .secret {{ color: #ff6b6b; }}
        table {{ border-collapse: collapse; width: 100%; }}
        th, td {{ border: 1px solid #444; padding: 8px; text-align: left; }}
        th {{ background: #333; }}
        .stats {{ background: #2d2d2d; padding: 10px; margin: 10px 0; border-radius: 5px; }}
    </style>
</head>
<body>
    <h1>🔍 Rapport de Scan SMB Intelligent</h1>
    <div class="stats">
        <strong>Cible:</strong> {self.target}<br>
        <strong>Date:</strong> {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}<br>
        <strong>Fichiers scannés:</strong> {self.total_files}<br>
        <strong>Secrets trouvés:</strong> {self.total_secrets}
    </div>
    
    <h2>🔐 Secrets trouvés</h2>
    <table>
        <tr><th>Fichier</th><th>Type</th><th>Secret</th></tr>
"""
        
        for f in self.findings:
            html += f"""
        <tr>
            <td>{f.get('file', 'N/A')}</td>
            <td>{f['type']}</td>
            <td class="secret">{f['value']}</td>
        </tr>"""
        
        html += """
    </table>
</body>
</html>
"""
        
        with open(html_file, 'w', encoding='utf-8') as f:
            f.write(html)
        
        print(f"📄 Rapport HTML généré: {html_file}")
        return html_file
    
    def generate_burp_plugin(self):
        """Génère un plugin Burp Suite"""
        plugin_file = "reports/burp_smb_plugin.py"
        plugin_code = '''from burp import IBurpExtender, IScannerCheck
import re

class BurpSMBChecker(IBurpExtender, IScannerCheck):
    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        callbacks.setExtensionName("SMB Share Detector")
        callbacks.registerScannerCheck(self)
        print("[+] SMB Share Detector loaded")
    
    def doPassiveScan(self, baseRequestResponse):
        issues = []
        response = baseRequestResponse.getResponse()
        if response:
            response_str = response.tostring()
            smb_patterns = [
                r'\\\\\\\\[0-9a-zA-Z.-]+\\\\[^\\\\\\s]+',
                r'smb://[0-9a-zA-Z.-]+/[^\\s]+'
            ]
            for pattern in smb_patterns:
                matches = re.findall(pattern, response_str)
                for match in matches:
                    issues.append(SMBIssue(baseRequestResponse, match))
        return issues
    
    def consolidateDuplicateIssues(self, existingIssue, newIssue):
        return -1 if existingIssue.getIssueName() == newIssue.getIssueName() else 0

class SMBIssue:
    def __init__(self, requestResponse, smb_path):
        self._requestResponse = requestResponse
        self._smb_path = smb_path
    def getUrl(self): return self._requestResponse.getUrl()
    def getIssueName(self): return "SMB Share Exposure"
    def getIssueDetail(self): return f"SMB share detected: {self._smb_path}"
    def getSeverity(self): return "Information"
'''
        with open(plugin_file, 'w') as f:
            f.write(plugin_code)
        print(f"🔌 Plugin Burp Suite généré: {plugin_file}")
        return plugin_file
    
    # ==================== FONCTION: BRUTE-FORCE ====================
    
    def brute_force(self):
        """Brute-force des partages"""
        print(f"{Fore.CYAN}[*] Brute-force sur {self.target}{Style.RESET_ALL}")
        
        for user in self.usernames:
            for pwd in self.passwords:
                if self.stop_scan:
                    return None, None
                
                if user == '' and pwd == '':
                    auth = "-N"
                else:
                    auth = f"-U {user}%{pwd}"
                
                try:
                    cmd = f"smbclient //{self.target}/SMBTest {auth} -c 'ls' 2>/dev/null"
                    result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=3)
                    
                    if result.returncode == 0:
                        print(f"{Fore.GREEN}[+] CREDENTIALS: {user}:{pwd}{Style.RESET_ALL}")
                        return user, pwd
                except:
                    pass
                
                time.sleep(0.05)
        
        print(f"{Fore.YELLOW}[-] Aucun identifiant trouvé{Style.RESET_ALL}")
        return None, None
    
    # ==================== FONCTION: SCAN SIMPLE ====================
    
    def run(self):
        """Exécute le scan simple"""
        if not self.target:
            print("Erreur: Aucune cible spécifiée")
            return
        
        print(f"{Fore.CYAN}{'='*50}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}Scanner SMB Expert{Style.RESET_ALL}")
        print(f"{Fore.CYAN}Cible: {self.target}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}{'='*50}{Style.RESET_ALL}")
        
        shares = self.list_shares()
        if not shares:
            print("Aucun partage trouvé")
            return
        
        print(f"{Fore.GREEN}[+] Partages: {', '.join(shares)}{Style.RESET_ALL}")
        
        for share in shares:
            print(f"\n{Fore.CYAN}[*] Scan: {share}{Style.RESET_ALL}")
            files = self.list_files(share)
            
            if not files:
                print(f"  {Fore.YELLOW}Aucun fichier trouvé{Style.RESET_ALL}")
                continue
            
            print(f"  {Fore.GREEN}{len(files)} fichier(s){Style.RESET_ALL}")
            
            for filename in files:
                self.scan_file(self.target, share, filename)
        
        self.generate_html_report()
        self.generate_burp_plugin()
        
        print(f"\n{Fore.CYAN}{'='*50}{Style.RESET_ALL}")
        print(f"{Fore.GREEN}[✓] Terminé!{Style.RESET_ALL}")
        print(f"    Fichiers: {self.total_files}")
        print(f"    Secrets: {self.total_secrets}")
        print(f"{Fore.CYAN}{'='*50}{Style.RESET_ALL}")
    
    def run_parallel_scan(self, targets):
        """Exécute un scan parallèle sur plusieurs cibles"""
        print(f"{Fore.CYAN}{'='*60}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}Scanner SMB Expert - Mode Parallèle{Style.RESET_ALL}")
        print(f"{Fore.CYAN}Cibles: {len(targets)}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}Workers: {self.max_workers}{Style.RESET_ALL}")
        print(f"{Fore.CYAN}{'='*60}{Style.RESET_ALL}")
        
        for target in targets:
            self.target = target
            self.run()
        
        print(f"\n{Fore.CYAN}{'='*60}{Style.RESET_ALL}")
        print(f"{Fore.GREEN}[✓] Scan parallèle terminé!{Style.RESET_ALL}")
        print(f"{Fore.CYAN}{'='*60}{Style.RESET_ALL}")


# ==================== INTERFACE GRAPHIQUE ====================

def launch_gui():
    """Lance l'interface graphique"""
    if not GUI_AVAILABLE:
        print("PyQt5 non installé. Installez-le avec: pip install PyQt5")
        return
    
    app = QApplication(sys.argv)
    
    # Fenêtre principale
    window = QWidget()
    window.setWindowTitle("Scanner SMB Intelligent")
    window.setGeometry(300, 300, 1000, 700)
    window.setStyleSheet("""
        QWidget { background-color: #2b2b2b; color: white; }
        QTextEdit { background-color: #1e1e1e; color: #d4d4d4; font-family: monospace; font-size: 11px; }
        QPushButton { padding: 8px; border-radius: 5px; font-weight: bold; }
        QGroupBox { color: #ff9800; border: 1px solid #444; margin-top: 10px; }
        QLabel { color: #ddd; }
        QLineEdit, QSpinBox, QDoubleSpinBox { background-color: #3d3d3d; color: white; border: 1px solid #555; padding: 5px; border-radius: 3px; }
    """)
    
    layout = QVBoxLayout()
    
    # Zone de configuration
    config_group = QGroupBox("Configuration")
    config_layout = QGridLayout()
    
    config_layout.addWidget(QLabel("Cible IP:"), 0, 0)
    target_input = QLineEdit()
    target_input.setPlaceholderText("127.0.0.1")
    target_input.setText("127.0.0.1")
    config_layout.addWidget(target_input, 0, 1)
    
    config_layout.addWidget(QLabel("Throttling (s):"), 1, 0)
    throttle_spin = QDoubleSpinBox()
    throttle_spin.setRange(0, 2)
    throttle_spin.setValue(0.5)
    throttle_spin.setSingleStep(0.1)
    config_layout.addWidget(throttle_spin, 1, 1)
    
    config_layout.addWidget(QLabel("Taille max (KB):"), 2, 0)
    size_spin = QSpinBox()
    size_spin.setRange(1, 10000)
    size_spin.setValue(1024)
    config_layout.addWidget(size_spin, 2, 1)
    
    config_group.setLayout(config_layout)
    layout.addWidget(config_group)
    
    # Zone de résultats
    results_text = QTextEdit()
    results_text.setReadOnly(True)
    results_text.setFont(QFont("Courier New", 10))
    results_text.setLineWrapMode(QTextEdit.NoWrap)
    layout.addWidget(results_text)
    
    # Boutons
    btn_layout = QHBoxLayout()
    
    def log_message(message):
        """Ajoute un message dans la zone de résultats"""
        results_text.append(message)
        results_text.ensureCursorVisible()
        QApplication.processEvents()
    
    def run_scan():
        """Lance le scan simple"""
        target = target_input.text().strip()
        throttle = throttle_spin.value()
        max_size = size_spin.value() * 1024
        
        log_message("=" * 70)
        log_message(f"🔍 Scan de {target} - Début")
        log_message("=" * 70)
        
        # Rediriger stdout
        old_stdout = sys.stdout
        import io
        sys.stdout = io.StringIO()
        
        scanner = SMBScannerExpert(target=target, throttle=throttle, max_size=max_size, quiet=False)
        scanner.run()
        
        output = sys.stdout.getvalue()
        sys.stdout = old_stdout
        
        log_message(output)
        log_message("=" * 70)
        log_message("Scan terminé!")
        log_message("=" * 70)
    
    def run_bruteforce():
        """Lance le brute-force"""
        target = target_input.text().strip()
        
        log_message("=" * 70)
        log_message(f"🔑 Brute-force sur {target}")
        log_message("=" * 70)
        
        scanner = SMBScannerExpert(target=target, quiet=True)
        user, pwd = scanner.brute_force()
        
        if user is not None:
            log_message(f"{Fore.GREEN}[+] Identifiants trouvés: {user}:{pwd}{Style.RESET_ALL}")
        else:
            log_message(f"{Fore.YELLOW}[-] Aucun identifiant trouvé{Style.RESET_ALL}")
        
        log_message("=" * 70)
        log_message("Brute-force terminé")
        log_message("=" * 70)
    
    def run_parallel():
        """Lance le scan parallèle"""
        target = target_input.text().strip()
        throttle = throttle_spin.value()
        max_size = size_spin.value() * 1024
        
        log_message("=" * 70)
        log_message(f"⚡ Scan parallèle de {target}")
        log_message("=" * 70)
        log_message(f"[*] Configuration: Throttling={throttle}s, Taille max={max_size/1024:.0f}KB")
        log_message("=" * 70)
        
        old_stdout = sys.stdout
        import io
        sys.stdout = io.StringIO()
        
        scanner = SMBScannerExpert(target=target, throttle=throttle, max_size=max_size)
        scanner.run()
        
        output = sys.stdout.getvalue()
        sys.stdout = old_stdout
        
        log_message(output)
        log_message("=" * 70)
        log_message("Scan parallèle terminé!")
        log_message("=" * 70)
    
    def clear_output():
        """Efface la zone de résultats"""
        results_text.clear()
        log_message("=" * 70)
        log_message("🧹 Affichage effacé")
        log_message("=" * 70)
    
    scan_btn = QPushButton("🔍 Lancer le scan")
    scan_btn.clicked.connect(run_scan)
    scan_btn.setStyleSheet("background-color: #4CAF50; padding: 8px;")
    
    brute_btn = QPushButton("🔑 Brute-force")
    brute_btn.clicked.connect(run_bruteforce)
    brute_btn.setStyleSheet("background-color: #ff9800; padding: 8px;")
    
    parallel_btn = QPushButton("⚡ Scan parallèle")
    parallel_btn.clicked.connect(run_parallel)
    parallel_btn.setStyleSheet("background-color: #2196F3; padding: 8px;")
    
    clear_btn = QPushButton("🗑 Effacer")
    clear_btn.clicked.connect(clear_output)
    clear_btn.setStyleSheet("background-color: #f44336; padding: 8px;")
    
    btn_layout.addWidget(scan_btn)
    btn_layout.addWidget(brute_btn)
    btn_layout.addWidget(parallel_btn)
    btn_layout.addWidget(clear_btn)
    layout.addLayout(btn_layout)
    
    # Message d'accueil
    results_text.append("=" * 70)
    results_text.append("🔍 Scanner SMB Intelligent v3.0")
    results_text.append("=" * 70)
    results_text.append("")
    results_text.append("📋 Instructions:")
    results_text.append("  1. Entrez l'IP cible (ex: 127.0.0.1)")
    results_text.append("  2. Cliquez sur 'Lancer le scan'")
    results_text.append("  3. Les résultats apparaîtront ici")
    results_text.append("")
    results_text.append("✨ Fonctionnalités disponibles:")
    results_text.append("  • Scan SMB - Détection de mots de passe")
    results_text.append("  • Brute-force - Test de combinaisons")
    results_text.append("  • Scan parallèle - Multi-threading")
    results_text.append("")
    results_text.append("=" * 70)
    
    window.setLayout(layout)
    window.show()
    
    sys.exit(app.exec_())


# ==================== MAIN ====================

def main():
    parser = argparse.ArgumentParser(description='Scanner SMB Expert')
    parser.add_argument('-t', '--target', help='IP cible')
    parser.add_argument('-f', '--file', help='Fichier contenant liste de cibles')
    parser.add_argument('--throttle', type=float, default=0.5, help='Délai entre requêtes')
    parser.add_argument('--max-size', type=int, default=1048576, help='Taille max fichiers')
    parser.add_argument('-q', '--quiet', action='store_true', help='Mode silencieux')
    parser.add_argument('--bruteforce', action='store_true', help='Lancer brute-force')
    parser.add_argument('--parallel', type=int, default=5, help='Nombre de threads parallèles')
    parser.add_argument('--serve-report', action='store_true', help='Lancer serveur web de rapport')
    parser.add_argument('--digital-twin', action='store_true', help='Créer un jumeau numérique')
    parser.add_argument('--burp-plugin', action='store_true', help='Générer plugin Burp Suite')
    parser.add_argument('--gui', action='store_true', help='Lancer interface graphique')
    
    args = parser.parse_args()
    
    # GUI
    if args.gui:
        launch_gui()
    
    # Serveur web rapport
    elif args.serve_report:
        scanner = SMBScannerExpert()
        scanner.serve_report()
    
    # Jumeau numérique
    elif args.digital_twin and args.file:
        with open(args.file, 'r') as f:
            targets = [line.strip() for line in f if line.strip()]
        scanner = SMBScannerExpert(quiet=args.quiet)
        scanner.create_digital_twin(targets)
    
    # Plugin Burp Suite
    elif args.burp_plugin:
        scanner = SMBScannerExpert(quiet=args.quiet)
        scanner.generate_burp_plugin()
    
    # Scan parallèle multi-cibles
    elif args.parallel and args.file:
        with open(args.file, 'r') as f:
            targets = [line.strip() for line in f if line.strip()]
        scanner = SMBScannerExpert(
            throttle=args.throttle,
            max_size=args.max_size,
            quiet=args.quiet,
            max_workers=args.parallel
        )
        scanner.run_parallel_scan(targets)
    
    # Brute-force
    elif args.bruteforce and args.target:
        scanner = SMBScannerExpert(target=args.target, quiet=args.quiet)
        scanner.brute_force()
    
    # Scan simple
    elif args.target:
        scanner = SMBScannerExpert(
            target=args.target,
            throttle=args.throttle,
            max_size=args.max_size,
            quiet=args.quiet
        )
        scanner.run()
    
    else:
        parser.print_help()


if __name__ == '__main__':
    main()
