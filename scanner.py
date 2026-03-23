#!/usr/bin/env python3
"""
Scanner SMB Intelligent - Version Stable
Fonctionnalités: Scan SMB, détection secrets, brute-force, interface graphique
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
from datetime import datetime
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

class SMBScanner:
    """Scanner SMB principal"""
    
    def __init__(self, target, throttle=0.5, max_size=1048576, quiet=False):
        self.target = target
        self.throttle = throttle
        self.max_size = max_size
        self.quiet = quiet
        self.total_files = 0
        self.total_secrets = 0
        self.findings = []
        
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
    
    def list_shares(self):
        """Liste les partages disponibles"""
        cmd = f"smbclient -L //{self.target} -N 2>/dev/null | grep Disk | awk '{{print $1}}'"
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        
        shares = []
        for line in result.stdout.split('\n'):
            share = line.strip()
            if share and share not in ['print$', 'IPC$']:
                shares.append(share)
        
        return shares
    
    def list_files(self, share):
        """Liste les fichiers dans un partage (non récursif simple)"""
        files = []
        
        try:
            cmd = f"smbclient //{self.target}/{share} -N -c 'ls' 2>/dev/null"
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
            
            for line in result.stdout.split('\n'):
                line = line.strip()
                if not line or line.startswith('blocks') or line.startswith('total'):
                    continue
                
                # Ignorer les dossiers
                if line.startswith('D'):
                    continue
                
                parts = line.split()
                if len(parts) >= 1:
                    filename = parts[0]
                    if filename not in ['.', '..']:
                        # Vérifier l'extension
                        ext = os.path.splitext(filename)[1].lower()
                        if ext in self.extensions:
                            files.append(filename)
            
        except Exception as e:
            self.logger.debug(f"Erreur listage {share}: {e}")
        
        return files
    
    def brute_force(self):
        """Brute-force des partages"""
        self.logger.info(f"{Fore.CYAN}[*] Brute-force sur {self.target}{Style.RESET_ALL}")
        
        for user in self.usernames:
            for pwd in self.passwords:
                if user == '' and pwd == '':
                    auth = "-N"
                else:
                    auth = f"-U {user}%{pwd}"
                
                cmd = f"smbclient //{self.target}/SMBTest {auth} -c 'ls' 2>/dev/null"
                result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
                
                if result.returncode == 0:
                    self.logger.warning(f"{Fore.GREEN}[+] CREDENTIALS: {user}:{pwd}{Style.RESET_ALL}")
                    return user, pwd
                
                time.sleep(0.1)
        
        self.logger.info(f"{Fore.YELLOW}[-] Aucun identifiant trouvé{Style.RESET_ALL}")
        return None, None
    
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
                    secrets.append({'type': ptype, 'secret': secret})
        
        return secrets
    
    def scan_file(self, share, filename):
        """Analyse un fichier"""
        try:
            time.sleep(self.throttle)
            
            with tempfile.NamedTemporaryFile(delete=False) as tmp:
                tmp_path = tmp.name
            
            safe_filename = filename.replace('"', '\\"')
            cmd = f"smbclient //{self.target}/{share} -N -c 'get \"{safe_filename}\" {tmp_path}' 2>/dev/null"
            subprocess.run(cmd, shell=True)
            
            if os.path.exists(tmp_path) and os.path.getsize(tmp_path) > 0:
                file_size = os.path.getsize(tmp_path)
                
                if file_size > self.max_size:
                    os.unlink(tmp_path)
                    return
                
                with open(tmp_path, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()
                
                secrets = self.search_secrets(content)
                
                if secrets:
                    self.total_secrets += len(secrets)
                    self.logger.warning(f"{Fore.RED}[!] {filename}{Style.RESET_ALL}")
                    for s in secrets:
                        self.logger.warning(f"    → {s['type']}: {s['secret']}")
                        self.findings.append({
                            'file': filename,
                            'share': share,
                            'type': s['type'],
                            'secret': s['secret']
                        })
                
                self.total_files += 1
            
            os.unlink(tmp_path)
            
        except Exception as e:
            self.logger.debug(f"Erreur {filename}: {e}")
    
    def run(self):
        """Exécute le scan"""
        self.logger.info(f"{Fore.CYAN}{'='*50}{Style.RESET_ALL}")
        self.logger.info(f"{Fore.CYAN}Scanner SMB Intelligent{Style.RESET_ALL}")
        self.logger.info(f"{Fore.CYAN}Cible: {self.target}{Style.RESET_ALL}")
        self.logger.info(f"{Fore.CYAN}{'='*50}{Style.RESET_ALL}")
        
        shares = self.list_shares()
        if not shares:
            self.logger.error("Aucun partage trouvé")
            return
        
        self.logger.info(f"{Fore.GREEN}[+] Partages: {', '.join(shares)}{Style.RESET_ALL}")
        
        for share in shares:
            self.logger.info(f"\n{Fore.CYAN}[*] Scan: {share}{Style.RESET_ALL}")
            files = self.list_files(share)
            
            if not files:
                self.logger.info(f"  {Fore.YELLOW}Aucun fichier trouvé{Style.RESET_ALL}")
                continue
            
            self.logger.info(f"  {Fore.GREEN}{len(files)} fichier(s){Style.RESET_ALL}")
            
            for filename in files:
                self.scan_file(share, filename)
        
        # Export JSON
        report_file = f"reports/report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        with open(report_file, 'w') as f:
            json.dump({
                'target': self.target,
                'timestamp': datetime.now().isoformat(),
                'files_scanned': self.total_files,
                'secrets_found': self.total_secrets,
                'findings': self.findings
            }, f, indent=2)
        
        self.logger.info(f"\n{Fore.CYAN}{'='*50}{Style.RESET_ALL}")
        self.logger.info(f"{Fore.GREEN}[✓] Terminé!{Style.RESET_ALL}")
        self.logger.info(f"    Fichiers: {self.total_files}")
        self.logger.info(f"    Secrets: {self.total_secrets}")
        self.logger.info(f"    Rapport: {report_file}")
        self.logger.info(f"{Fore.CYAN}{'='*50}{Style.RESET_ALL}")


def launch_gui():
    """Lance l'interface graphique"""
    if not GUI_AVAILABLE:
        print("PyQt5 non installé. Installez-le avec: pip install PyQt5")
        return
    
    app = QApplication(sys.argv)
    
    # Fenêtre principale
    window = QWidget()
    window.setWindowTitle("Scanner SMB Intelligent")
    window.setGeometry(300, 300, 800, 600)
    window.setStyleSheet("background-color: #2b2b2b; color: white;")
    
    layout = QVBoxLayout()
    
    # Zone de configuration
    config_group = QGroupBox("Configuration")
    config_layout = QGridLayout()
    
    config_layout.addWidget(QLabel("Cible:"), 0, 0)
    target_input = QLineEdit()
    target_input.setPlaceholderText("127.0.0.1")
    target_input.setText("127.0.0.1")
    config_layout.addWidget(target_input, 0, 1)
    
    config_layout.addWidget(QLabel("Throttling (s):"), 1, 0)
    throttle_spin = QDoubleSpinBox()
    throttle_spin.setRange(0, 2)
    throttle_spin.setValue(0.5)
    config_layout.addWidget(throttle_spin, 1, 1)
    
    config_group.setLayout(config_layout)
    layout.addWidget(config_group)
    
    # Zone de résultats
    results_text = QTextEdit()
    results_text.setReadOnly(True)
    results_text.setFont(QFont("Courier", 10))
    results_text.setStyleSheet("background-color: #1e1e1e; color: #d4d4d4;")
    layout.addWidget(results_text)
    
    # Boutons
    btn_layout = QHBoxLayout()
    
    def run_scan():
        target = target_input.text().strip()
        throttle = throttle_spin.value()
        
        results_text.append("=" * 60)
        results_text.append(f"Scan de {target} - Début")
        results_text.append("=" * 60)
        
        # Rediriger stdout vers la zone de texte
        old_stdout = sys.stdout
        from io import StringIO
        sys.stdout = StringIO()
        
        scanner = SMBScanner(target, throttle=throttle, quiet=False)
        scanner.run()
        
        output = sys.stdout.getvalue()
        sys.stdout = old_stdout
        
        results_text.append(output)
        results_text.append("=" * 60)
        results_text.append("Scan terminé!")
        results_text.append("=" * 60)
    
    def run_bruteforce():
        target = target_input.text().strip()
        results_text.append(f"[*] Brute-force sur {target}")
        
        scanner = SMBScanner(target, quiet=True)
        user, pwd = scanner.brute_force()
        
        if user:
            results_text.append(f"[+] Trouvé: {user}:{pwd}")
        else:
            results_text.append("[-] Aucun identifiant trouvé")
    
    scan_btn = QPushButton("Lancer le scan")
    scan_btn.clicked.connect(run_scan)
    scan_btn.setStyleSheet("background-color: #4CAF50; padding: 8px;")
    
    brute_btn = QPushButton("Brute-force")
    brute_btn.clicked.connect(run_bruteforce)
    brute_btn.setStyleSheet("background-color: #ff9800; padding: 8px;")
    
    btn_layout.addWidget(scan_btn)
    btn_layout.addWidget(brute_btn)
    layout.addLayout(btn_layout)
    
    window.setLayout(layout)
    window.show()
    
    sys.exit(app.exec_())


def main():
    parser = argparse.ArgumentParser(description='Scanner SMB Intelligent')
    parser.add_argument('-t', '--target', default='127.0.0.1', help='IP cible')
    parser.add_argument('--throttle', type=float, default=0.5, help='Délai entre requêtes')
    parser.add_argument('--max-size', type=int, default=1048576, help='Taille max fichiers')
    parser.add_argument('-q', '--quiet', action='store_true', help='Mode silencieux')
    parser.add_argument('--bruteforce', action='store_true', help='Lancer brute-force')
    parser.add_argument('--gui', action='store_true', help='Lancer interface graphique')
    
    args = parser.parse_args()
    
    if args.gui:
        launch_gui()
    elif args.bruteforce:
        scanner = SMBScanner(args.target, quiet=args.quiet)
        scanner.brute_force()
    else:
        scanner = SMBScanner(args.target, args.throttle, args.max_size, args.quiet)
        scanner.run()

if __name__ == '__main__':
    main()
