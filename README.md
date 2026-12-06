# Analyseur de Journaux de Sécurité & Vérificateur d'Intégrité de Fichiers

Application console Java professionnelle combinant l'analyse automatique de fichiers de journaux (Log Analyzer) et la surveillance de l'intégrité des fichiers (File Integrity Monitoring - FIM).

## Fonctionnalités

### 1. Analyseur de Journaux (Log Analyzer)
- Lecture et filtrage de fichiers de logs système ou réseau.
- Détection automatique de motifs suspects via expressions régulières (Regex) :
  - Tentatives d'accès échouées (failed login, invalid user, denied, rejected...)
  - Erreurs critiques (critical, fatal, out of memory, kernel panic...)
  - Attaques par force brute (brute force, account lock...)
  - Élévation de privilèges (sudo, su, privilege escalation...)
  - Adresses IP suspectes associées à des échecs
- Marquage des entrées suspectes et affichage coloré par niveau de gravité.

### 2. Vérificateur d'Intégrité (FIM)
- Génération d'une baseline d'empreintes SHA-256 d'un dossier cible.
- Comparaison dynamique avec l'état actuel pour détecter :
  - Fichiers modifiés
  - Fichiers ajoutés
  - Fichiers supprimés
- Stockage sécurisé de la baseline dans un fichier texte (chemin|hash).

### 3. Interface & Rapports
- Interface Console Interactive (CLI) en français avec codes couleurs ANSI.
- Export des résultats au format texte (.txt) ou JSON (.json).
- Résumé coloré des alertes critiques dans la console.

## Technologies & Concepts Java

- `java.security.MessageDigest` — calcul des empreintes SHA-256
- `java.nio.file` / `java.io` — manipulation avancée des E/S et parcours récursif
- `java.util.regex` (Pattern/Matcher) — détection de motifs dans les logs
- Collections (`Map`, `List`) — stockage et comparaison des données
- POO — encapsulation, modularité, classes dédiées par responsabilité

## Structure du Projet

```
security-log-analyzer/
├── src/
│   └── com/
│       └── securityanalyzer/
│           ├── Main.java                 # Point d'entree & CLI interactive
│           ├── LogAnalyzer.java          # Analyse de logs + regex
│           ├── FileIntegrityMonitor.java # Baseline SHA-256 + comparaison
│           ├── ReportGenerator.java      # Export rapport TXT / JSON
│           ├── util/
│           │   └── Ansi.java             # Couleurs ANSI console
│           └── model/
│               ├── LogEntry.java         # Entree de journal
│               └── FileChange.java       # Changement d'integrite
├── sample-logs/
│   └── system.log                        # Exemple de fichier de log
├── baselines/                            # Dossier des baselines generees
└── reports/                              # Dossier des rapports generes
```

## Compilation & Exécution

### Prérequis
- JDK 8 ou version ultérieure

### Compilation
```bash
cd security-log-analyzer
javac -d out src/com/securityanalyzer/*.java src/com/securityanalyzer/model/*.java src/com/securityanalyzer/util/*.java
```

### Exécution
```bash
java -cp out com.securityanalyzer.Main
```

## Utilisation

1. **Analyser un fichier de log** : saisissez le chemin d'un fichier `.log` ou `.txt`. L'outil affiche les entrées suspectes avec coloration.
2. **Générer une baseline** : choisissez un dossier cible et un fichier de sortie pour stocker les empreintes SHA-256.
3. **Vérifier l'intégrité** : comparez l'état actuel d'un dossier avec une baseline existante pour détecter modifications, ajouts et suppressions.
4. **Exporter un rapport** : enregistrez les résultats dans un fichier `.txt` ou `.json`.

## Exemple de rapport (TXT)

```
================================================
  RAPPORT D'ANALYSE DE SECURITE
  Log Analyzer & File Integrity Checker
  Genere le : 2026-11-29 18:30:00
================================================

--- ANALYSE DES JOURNAUX ---
Total d'entrees analysees : 23
Entrees suspectes detectees : 12

ALERTES SUSPECTES :
------------------------------------------------
  [2026-11-28 08:12:45] ERROR | sshd | Failed password for root from 10.0.0.5 port 22 ssh2
  ...

--- VERIFICATION D'INTEGRITE DES FICHIERS ---
Changements detectes : 3
------------------------------------------------
  MODIFIE   | config/app.conf | baseline=abc123... | actuel=def456...
  AJOUTE    | tmp/malware.exe | hash=789xyz...
  SUPPRIME  | old/backup.bak | baseline=aaa111...

================================================
  Fin du rapport
================================================
```

## Licence

Projet pédagogique — usage libre.
