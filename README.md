# 🛡️ SMB Intelligent Scanner

**SMB Intelligent Scanner** est un outil avancé de cybersécurité développé en Python permettant d'auditer automatiquement les partages réseau SMB (Windows/Samba), d'identifier les informations sensibles exposées et de détecter les risques de fuite de données.

L'outil combine une analyse heuristique basée sur des expressions régulières (Regex), une architecture multithreadée et un système de reporting pour faciliter les audits de sécurité des infrastructures réseau.

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.8%2B-blue?logo=python" alt="Python">
  <img src="https://img.shields.io/badge/License-MIT-green" alt="MIT License">
  <img src="https://img.shields.io/badge/Tests-PyTest-brightgreen?logo=pytest" alt="PyTest">
  <img src="https://img.shields.io/badge/GUI-PyQt5-orange" alt="PyQt5">
  <img src="https://img.shields.io/badge/Protocol-SMB2%2F3-blue" alt="SMB2/SMB3">
</p>

---

## 📋 Table des matières

- [Présentation du projet](#-présentation-du-projet)
- [Fonctionnalités principales](#-fonctionnalités-principales)
- [Détection des informations sensibles](#-détection-des-informations-sensibles)
- [Architecture du projet](#-architecture-du-projet)
- [Démonstration](#-démonstration)
- [Prérequis](#-prérequis)
- [Installation](#-installation)
- [Utilisation](#-utilisation)
- [Options disponibles](#-options-disponibles)
- [Rapports générés](#-rapports-générés)
- [Tests et qualité](#-tests-et-qualité)
- [Sécurité et bonnes pratiques](#-sécurité-et-bonnes-pratiques)
- [Avertissement légal](#-avertissement-légal)
- [Licence](#-licence)
- [Auteur](#-auteur)

---

## 🎯 Présentation du projet

Les partages réseau SMB peuvent représenter une source importante de risques pour la sécurité des systèmes d'information lorsqu'ils contiennent des fichiers confidentiels, des identifiants ou des données personnelles accessibles sans protection suffisante.

**SMB Intelligent Scanner** a pour objectif d'automatiser l'identification de ces risques en analysant les fichiers accessibles à travers les partages SMB.

Il permet notamment de :

- Identifier les fichiers contenant des secrets exposés.
- Détecter les données personnelles et informations confidentielles.
- Analyser plusieurs cibles réseau.
- Accélérer les audits grâce au traitement parallèle.
- Générer des rapports détaillés pour faciliter l'analyse des résultats.

## 🚀 Fonctionnalités principales

### 🔍 1. Détection intelligente

Analyse du contenu des fichiers à l'aide d'expressions régulières et de règles heuristiques pour identifier les informations sensibles.

### ⚡ 2. Analyse multithreadée

Utilisation du multithreading pour accélérer l'analyse de plusieurs fichiers et partages réseau.

### 🌐 3. Support SMB2/SMB3

Prise en charge des protocoles SMB2 et SMB3 pour communiquer avec les environnements Windows et Samba.

### 📊 4. Génération de rapports

Création automatique de rapports dans deux formats :

- **HTML** : présentation visuelle des résultats.
- **JSON** : données structurées pour une exploitation ultérieure.

### 🖥️ 5. Interface graphique

Interface utilisateur développée avec PyQt5 permettant de lancer et de suivre les analyses sans utiliser directement la ligne de commande.

### 🛡️ 6. Gestion des performances et des erreurs

- Gestion des erreurs de connexion.
- Mode Throttling pour limiter la fréquence des requêtes.
- Gestion des exceptions.
- Optimisation des ressources réseau.

---

## 🔐 Détection des informations sensibles

Le scanner recherche plusieurs catégories d'informations potentiellement exposées.

| Catégorie | Exemples de détection |
|---|---|
| Mots de passe | `password=`, `pwd=` |
| Clés API | AWS, Stripe, Google, GitHub |
| Tokens | Jetons d'authentification et clés d'accès |
| Données personnelles (PII) | Emails, numéros de téléphone |
| Données financières | Numéros de cartes bancaires |
| Connexions aux bases de données | Chaînes de connexion contenant des identifiants |

**Approche technique :**

- Expressions régulières (Regex).
- Analyse heuristique.
- Identification de motifs sensibles.
- Analyse automatisée des fichiers accessibles.

---

## 🏗️ Architecture du projet

```text
smb-scanner/
│
├── scanner.py
│   └── Script principal et logique de scan
│
├── smb2_support.py
│   └── Gestion du support SMB2/SMB3
│
├── requirements.txt
│   └── Dépendances Python
│
├── README.md
│   └── Documentation du projet
│
├── tests/
│   ├── test_scanner.py
│   └── test_smb2.py
│
├── docs/
│   └── source/
│       └── Documentation Sphinx
│
├── reports/
│   ├── report_2026.html
│   └── report_2026.json
│
├── assets/
│   └── demo_gui.png
│
└── LICENSE
```

---

## 📸 Démonstration

Les captures d'écran suivantes peuvent illustrer l'utilisation de l'outil.

### Interface graphique

![SMB Scanner GUI](assets/demo_gui.png)

*Interface graphique du scanner SMB.*

### Analyse en ligne de commande

Ajouter ici une capture d'écran montrant une analyse SMB et les résultats obtenus.

---

## 🛠️ Prérequis

Avant d'installer le projet, assurez-vous de disposer des éléments suivants :

- Python 3.8 ou version supérieure.
- pip.
- Git.
- Un environnement Windows ou Linux.
- Un réseau local contenant des partages SMB accessibles.
- Des autorisations nécessaires pour effectuer les analyses.

---

## 📥 Installation

### 1. Cloner le repository

```bash
git clone https://github.com/emna401/smb-scanner.git
```

### 2. Accéder au dossier

```bash
cd smb-scanner
```

### 3. Créer un environnement virtuel

**Linux / macOS :**

```bash
python3 -m venv venv
source venv/bin/activate
```

**Windows :**

```powershell
python -m venv venv
venv\Scripts\activate
```

### 4. Installer les dépendances

```bash
pip install -r requirements.txt
```

---

## 💻 Utilisation

### 1. Mode ligne de commande (CLI)

**Scanner une cible unique :**

```bash
python scanner.py -t 192.168.1.100
```

**Scanner avec limitation de fréquence :**

```bash
python scanner.py -t 192.168.1.100 --throttle 1.0
```

**Scanner plusieurs cibles :**

```bash
python scanner.py -f targets.txt --parallel 10
```

### 2. Mode interface graphique (GUI)

Pour lancer l'interface graphique :

```bash
python scanner.py --gui
```

---

## ⚙️ Options disponibles

| Option | Description |
|---|---|
| `-t`, `--target` | Adresse IP ou nom d'hôte de la cible |
| `-f`, `--file` | Fichier contenant une liste de cibles |
| `--gui` | Lancement de l'interface graphique PyQt5 |
| `--throttle` | Délai entre les requêtes en secondes |
| `--bruteforce` | Option de test de sécurité des partages protégés |
| `--output` | Dossier de destination des rapports |
| `--parallel` | Nombre de traitements parallèles |

---

## 📊 Rapports générés

À la fin d'une analyse, l'outil peut générer des rapports dans les formats HTML et JSON.

### Rapport HTML

Fournit une présentation visuelle des résultats, facilitant leur consultation et leur interprétation.

### Rapport JSON

Permet de récupérer les résultats sous forme structurée pour une exploitation automatisée ou une intégration avec d'autres outils.

Les rapports peuvent notamment contenir :

- Les fichiers analysés.
- Les informations sensibles détectées.
- Les catégories de vulnérabilités identifiées.
- Les résultats de l'analyse.
- Les détails des erreurs rencontrées.

---

## 🧪 Tests et qualité du code

Le projet intègre des tests unitaires avec **PyTest** afin de vérifier le fonctionnement des principales fonctionnalités.

### Exécuter les tests

```bash
pytest tests/ -v
```

### Générer un rapport de couverture

```bash
pytest tests/ --cov=. --cov-report=html
```

### Consulter le rapport

```bash
firefox htmlcov/index.html
```

La documentation technique peut également être générée avec Sphinx.

---

## 🛡️ Sécurité et bonnes pratiques

Pour garantir une utilisation responsable de l'outil :

- Effectuer les analyses uniquement sur des infrastructures autorisées.
- Éviter de stocker les mots de passe et tokens découverts dans des rapports non protégés.
- Protéger les fichiers de résultats.
- Limiter la fréquence des requêtes pour éviter de surcharger le réseau.
- Utiliser des environnements de laboratoire pour les tests.

---

## ⚠️ Avertissement légal

**SMB Intelligent Scanner est destiné exclusivement à des fins éducatives, de recherche en cybersécurité et d'audits de sécurité autorisés.**

L'utilisation de cet outil sur des réseaux, serveurs ou systèmes sans l'autorisation explicite de leur propriétaire est interdite.

L'auteur décline toute responsabilité en cas d'utilisation abusive ou illégale de cet outil.

---

## 📄 Licence

Ce projet est distribué sous licence **MIT**.

Consultez le fichier [LICENSE](LICENSE) pour plus d'informations.

---

## 👩‍💻 Auteur

**Emna Daoud**

Étudiante en Master Professionnel Audit et Sécurité Informatique, intéressée par la cybersécurité, l'audit de sécurité et les tests d'intrusion.

- **GitHub :** [github.com/emna401](https://github.com/emna401)
- **LinkedIn :** [linkedin.com/in/daoud-emna](https://linkedin.com/in/daoud-emna)
- **Portfolio :** [emna-portfolio.netlify.app](https://emna-portfolio.netlify.app)

---

<p align="center">
  <b>🔐 Securing Networks Through Intelligent Security Auditing</b>
</p>
