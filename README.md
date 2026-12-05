🛡️ SMB Intelligent Scanner
Outil avancé de pentesting développé en Python pour auditer automatiquement les partages réseau SMB (Samba/Windows). Il détecte les secrets exposés (mots de passe, clés API, tokens) et les données sensibles (PII) avec une approche heuristique et multi-threadée.

https://img.shields.io/badge/Python-3.8%2B-blue
https://img.shields.io/badge/License-MIT-green
https://img.shields.io/badge/Tests-PyTest-green
https://img.shields.io/badge/GUI-PyQt5-orange

📋 Table des matières
Fonctionnalités Clés

Démonstration

Installation

Utilisation

Mode Ligne de Commande (CLI)

Options Disponibles

Structure du Projet

Tests & Qualité

Avertissement Légal

Licence

Auteur

🚀 Fonctionnalités Clés
🔍 Détection Intelligente : Utilise des expressions régulières (Regex) pour identifier :

Mots de passe en clair (password=..., pwd=...)

Clés API (AWS, Stripe, Google, GitHub)

Données PII (Emails, numéros de téléphone, cartes bancaires)

Chaînes de connexion bases de données

⚡ Performance : Scan multi-threadé pour analyser rapidement de grands volumes de fichiers.

📊 Reporting Complet : Génération automatique de rapports au format HTML (visuel) et JSON (structuré).

🖥️ Interface Graphique : GUI intuitive développée avec PyQt5 pour une utilisation facile sans ligne de commande.

🛡️ Sécurité & Robustesse : Support des protocoles SMB2/SMB3, gestion des erreurs, et mode "Throttling" pour éviter la saturation réseau.

✅ Qualité Code : Couverture de tests unitaires avec pytest et documentation API via Sphinx.

📸 Démonstration
(Insère ici une capture d'écran de ton interface graphique ou de ton terminal coloré)

https://assets/demo_gui.png

🛠️ Installation
Prérequis
Python 3.8+

Accès à un réseau local avec des partages SMB actifs

Étapes
1. Cloner le repository :

bash
git clone https://github.com/emna401/smb-scanner.git
cd smb-scanner
2. Créer un environnement virtuel (recommandé) :

bash
python3 -m venv venv
source venv/bin/activate  # Sur Linux/Mac
# venv\Scripts\activate   # Sur Windows
3. Installer les dépendances :

bash
pip install -r requirements.txt
💻 Utilisation
Mode Ligne de Commande (CLI)
Scanner une cible unique :

bash
python3 scanner.py -t 192.168.1.100
Scan avec throttling (plus discret) :

bash
python3 scanner.py -t 192.168.1.100 --throttle 1.0
Lancer l'interface graphique :

bash
python3 scanner.py --gui
Scan parallèle sur plusieurs cibles :

bash
python3 scanner.py -f targets.txt --parallel 10
Options Disponibles
Option	Description
-t, --target	Adresse IP ou nom d'hôte de la cible
-f, --file	Fichier texte contenant une liste de cibles
--gui	Lancer l'interface graphique PyQt5
--throttle	Délai entre les requêtes (secondes)
--bruteforce	Activer le mode brute-force sur les partages protégés
--output	Dossier de sortie pour les rapports
📂 Structure du Projet
text
smb-scanner/
├── scanner.py              # Script principal et logique de scan
├── smb2_support.py         # Module de support pour SMB2/SMB3
├── requirements.txt        # Dépendances Python
├── README.md               # Documentation
├── tests/                  # Tests unitaires
│   ├── test_scanner.py     # Tests de détection Regex et logique
│   └── test_smb2.py        # Tests de connexion SMB2
├── docs/                   # Documentation Sphinx
│   ├── source/
│   └── build/
├── reports/                # Rapports générés
│   ├── report_2026.html    # Exemple de rapport HTML
│   └── report_2026.json    # Exemple de rapport JSON
└── assets/                 # Images pour la documentation
🧪 Tests & Qualité
Le projet inclut une suite de tests unitaires pour garantir la fiabilité des détections.

Lancer les tests :

bash
pytest tests/ -v
Générer la couverture de code :

bash
pytest tests/ --cov=. --cov-report=html
firefox htmlcov/index.html
⚠️ Avertissement Légal
Cet outil est destiné uniquement à des fins éducatives et à des audits de sécurité autorisés. L'utilisation de ce scanner sur des réseaux ou des systèmes sans l'autorisation explicite du propriétaire est illégale et peut être punie par la loi. L'auteur ne saurait être tenu responsable d'une utilisation malveillante de ce logiciel.

📄 Licence
Distribué sous la licence MIT. Voir LICENSE pour plus d'informations.

👤 Auteur
Emna Daoud

LinkedIn : linkedin.com/in/daoud-emna

Portfolio : emna-portfolio.netlify.app
