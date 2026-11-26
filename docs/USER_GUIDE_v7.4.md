# Guide utilisateur dark-eye 7.4.0

## 1. À qui s’adresse dark-eye ?

dark-eye s’adresse aux analystes qui examinent du code, des binaires, des APK, des firmwares, des captures réseau, des échantillons malveillants, des projets web ou des configurations cloud. L’outil est conçu pour travailler d’abord localement, produire des résultats reproductibles et indiquer clairement quand une capacité spécialisée n’est pas disponible.

Utilisez dark-eye uniquement sur des données et des systèmes que vous êtes autorisé à analyser. Ce guide décrit l’analyse défensive, la validation de sécurité et les travaux de laboratoire. Il ne donne pas d’autorisation pour interagir avec des systèmes tiers.

## 2. Installation et premier diagnostic

### Installation minimale

```bash
git clone https://github.com/Durrell-229/r3con.git
cd dark-eye
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e .
```

### Installation par domaine

Installez uniquement les extras nécessaires lorsque la machine doit rester légère :

| Besoin | Installation |
|---|---|
| Analyse binaire | `python -m pip install -e '.[binary]'` |
| Reporting et templates | `python -m pip install -e '.[reporting]'` |
| Dashboard web | `python -m pip install -e '.[web]'` |
| AST C/C++ et exécution symbolique | `python -m pip install -e '.[ast,symbolic]'` |
| Fournisseurs IA optionnels | `python -m pip install -e '.[ai-all]'` |
| Environnement complet | `python -m pip install -e '.[full]'` |
| Développement et tests | `python -m pip install -e '.[dev]'` |

Le script complet peut installer les extras et préparer les répertoires locaux :

```bash
bash scripts/install_full.sh --yes
```

### Vérification initiale

```bash
dark-eye --version
dark-eye --help
dark-eye tools status
dark-eye tools doctor --json-output
python -m compileall -q .
python -m pytest -q
```

`tools status` donne une vue rapide. `tools doctor` est préférable avant une campagne, car il expose les versions, les bibliothèques et les capacités manquantes.

## 3. Choisir le bon mode

| Situation | Mode recommandé | Commande de départ |
|---|---|---|
| Comprendre ce que dark-eye va faire | Plan explicable | `dark-eye scan TARGET --explain-plan` |
| Audit reproductible complet | Scan orchestré | `dark-eye scan TARGET --profile auto` |
| Tester un outil externe isolément | Job contrôlé | `dark-eye runtime run TOOL ARGS...` |
| Lancer plusieurs outils pendant une session | Console interactive | `dark-eye interactive` |
| Déboguer un binaire local autorisé | Analyse dynamique | `dark-eye dynamic ...` ou `dark-eye gdb TARGET` |
| Exécuter un échantillon non fiable | Runner sandboxé | `dark-eye dynamic sandbox TARGET` puis `--execute` |
| Comparer deux versions | Analyse différentielle | `dark-eye compare OLD NEW` |
| Auditer les dépendances d’un projet | Supply chain | `dark-eye supply-chain scan PROJECT ...` |

Commencez par le plan lorsque vous ne connaissez pas encore les dépendances disponibles. Le plan indique les tâches, les outils absents, les fallbacks et les limites.

### Performance et progression

Pour suivre une analyse de répertoire dans un terminal compatible, la progression est active par défaut :

```bash
dark-eye scan ./project --workers 4 --progress
dark-eye scan ./project --no-progress
```

Le benchmark local crée un corpus temporaire déterministe et mesure la durée ainsi que le pic mémoire Python. Il ne lit pas les données du projet et ne contacte aucun service distant :

```bash
python scripts/benchmark.py --files 20 --runs 3 --workers 4 --output reports/benchmark.json
```

Conservez les résultats avec la version de dark-eye, la version de Python et le nombre de workers. Comparez des mesures obtenues dans des environnements similaires ; une valeur isolée ne constitue pas une régression ou une amélioration certaine.

### Contrôler le cache

dark-eye utilise deux caches locaux complémentaires : le cache de fichiers pour les analyses historiques et le cache de tâches pour l’orchestrateur unifié. Ils sont versionnés et restent locaux.

```bash
dark-eye cache status
dark-eye cache status --json-output
dark-eye cache verify
dark-eye cache clear --yes
```

`cache clear` supprime les résultats réutilisables, mais ne supprime pas les cibles, les rapports déjà exportés ou les workspaces analytiques. Après cette commande, le prochain scan recalculera les tâches nécessaires.

## 4. Console interactive colorée

Lancez la console avec :

```bash
dark-eye interactive
```

Le prompt est coloré et affiche la cible active :

```text
dark-eye> set target ./program
dark-eye(program)> show options
```

Commandes intégrées :

| Commande | Fonction |
|---|---|
| `help` | Afficher les commandes principales |
| `set target PATH` | Définir la cible courante |
| `show options` | Afficher le contexte courant |
| `theme cyber` | Changer la palette |
| `history` | Afficher l’historique de la session |
| `sessions` | Afficher les sessions enregistrées |
| `run COMMAND...` | Lancer un job externe borné |
| `jobs` | Lister les jobs de la session |
| `stop JOB_ID` | Arrêter un job |
| `clear` | Effacer l’affichage |
| `exit` | Fermer la console et nettoyer les jobs |

Les thèmes disponibles sont `matrix`, `cyber`, `amber` et `mono`. Le mode non coloré est utile pour la CI :

```bash
DARK_EYE_NO_COLOR=1 dark-eye interactive
```

### Jobs externes dans la console

```text
dark-eye> run file ./program
dark-eye> run strings -n 8 ./program
dark-eye> run readelf -h ./program
dark-eye> jobs
dark-eye> stop 657b499d64f242c3
```

Les jobs sont lancés avec un environnement réduit. Pour les outils locaux, le réseau est bloqué par défaut et le job peut continuer même si le noyau ou le conteneur interdit `unshare -n`. Utilise `--strict-network` si le job doit être refusé lorsque l’isolation réseau Linux complète n’est pas disponible. Un terminal shell libre n’est pas créé par `run`.

Les métadonnées des jobs terminés sont conservées localement sous `~/.dark-eye/jobs/` afin de permettre la traçabilité après fermeture de la commande :

```bash
dark-eye runtime jobs
dark-eye runtime jobs --json-output
dark-eye runtime show JOB_ID
dark-eye runtime clean --yes
```

Cette persistance concerne l’historique et les sorties bornées. Elle ne transforme pas un job batch en terminal interactif et ne permet pas de reprendre un processus après redémarrage.

## 5. Code source et audit SAST

Utilisez le domaine code source pour rechercher les risques de mémoire, d’injection, de secrets, de cryptographie, de concurrence et de configuration.

```bash
dark-eye audit file ./src/parser.c --report
dark-eye audit dir ./src --recursive --report
dark-eye scan ./src --profile auto --explain-plan
```

Pour une revue progressive, commencez par un fichier représentatif, vérifiez les findings, puis lancez l’analyse récursive. Les parseurs AST améliorent la précision pour C/C++ lorsque `tree-sitter` et `tree-sitter-c` sont installés. Sans ces dépendances, dark-eye peut utiliser un fallback textuel, qui doit être traité comme moins précis.

Avant de transmettre un finding à une équipe de développement, vérifiez le fichier, la ligne, le contexte et la recommandation. Un motif détecté dans un commentaire ou un code mort peut être un faux positif.

## 6. Binaires et reverse engineering

### Tri initial

```bash
dark-eye disasm file ./program --arch auto
dark-eye disasm strings ./program --min-len 6
dark-eye tools status
```

### Analyse structurée

```bash
dark-eye scan ./program --profile auto --explain-plan
dark-eye disasm imports ./program --vuln-check
dark-eye r2 ./program
dark-eye gdb ./program
```

Utilisez `r2` ou `gdb` uniquement lorsque l’outil est installé et que le binaire appartient au périmètre autorisé. Les commandes de débogage peuvent exécuter du code contenu dans la cible. Pour un binaire non fiable, préférez un environnement de laboratoire séparé.

### Différentiel

```bash
dark-eye compare ./program-old ./program-new --kind binary --format md --output binary-diff.md
```

Un différentiel sert à identifier les fonctions, protections, imports et strings modifiés. Il ne prouve pas à lui seul qu’une modification est vulnérable.

## 7. APK et applications mobiles

```bash
dark-eye apk analyze ./application.apk --report
dark-eye apk manifest ./AndroidManifest.xml
dark-eye apk permissions ./application.apk
```

Commencez par le manifeste, les permissions, les URLs, les secrets et les composants exportés. Ajoutez `jadx`, `apktool`, `aapt` et `apksigner` lorsque la décompilation, les ressources, la signature ou le DEX doivent être examinés.

Conservez l’APK original, son hash et la version des outils dans le dossier de campagne. Ne publiez pas de secrets ou de certificats extraits dans un rapport public.

## 8. Firmware et IoT

```bash
dark-eye firmware analyze ./firmware.bin --report
dark-eye firmware extract ./firmware.bin --output ./extracted
dark-eye firmware strings ./firmware.bin --min-len 6
dark-eye firmware entropy ./firmware.bin
```

Utilisez `binwalk` pour l’extraction lorsqu’il est disponible. L’extraction doit être réalisée dans un répertoire de travail dédié, car elle peut produire beaucoup de fichiers. Après extraction, recherchez les identifiants, clés, scripts de démarrage, services réseau et versions de composants.

L’analyse firmware est principalement statique. L’émulation ou le démarrage d’une image nécessite une infrastructure séparée et ne doit pas être improvisé dans le processus principal de dark-eye.

## 9. Réseau et PCAP

```bash
dark-eye network analyze ./capture.pcap
dark-eye network flow ./capture.pcap
dark-eye network dns ./capture.pcap
dark-eye network threat ./capture.pcap
dark-eye network tools ./capture.pcap
```

Utilisez `tshark` pour les champs de protocole et `zeek` pour les journaux hors ligne lorsque ces outils sont disponibles. Pour une capture live :

```bash
dark-eye network live eth0 --duration 60
```

La capture live peut nécessiter des privilèges et doit être limitée à une interface et une durée approuvées. Une capture réseau peut contenir des secrets, des tokens ou des données personnelles. Stockez-la dans un emplacement privé et définissez une durée de conservation.

## 10. Malware et échantillons suspects

```bash
dark-eye malware analyze ./sample --profile full
dark-eye malware pe ./sample
dark-eye malware elf ./sample
dark-eye malware ioc ./sample
dark-eye malware anti ./sample
dark-eye dynamic sandbox ./sample
```

Le runner sandboxé fonctionne d’abord en mode plan. Aucun processus n’est lancé tant que `--execute` n’est pas fourni. Le réseau est coupé par défaut et l’exécution peut être refusée lorsque l’isolation réseau n’est pas disponible.

```bash
dark-eye dynamic sandbox ./sample --plan
dark-eye dynamic sandbox ./sample --execute --timeout 10 --mem-mb 256
```

N’activez `--allow-network` que dans un laboratoire contrôlé disposant d’une surveillance et d’une autorisation explicites. Les résultats comportementaux sont bornés par les limites du runner et ne constituent pas une preuve d’absence de comportement.

## 11. Web et projets applicatifs

```bash
dark-eye web --help
dark-eye audit dir ./web-app --recursive --report
dark-eye scan ./web-app --profile auto
```

L’analyse locale couvre notamment les injections, secrets, configurations et patterns de code. L’intégration d’outils comme Nuclei doit être limitée à des cibles autorisées. Ne lancez pas de scan distant contre un domaine tiers sans mandat documenté.

## 12. Supply chain, cloud et conteneurs

```bash
dark-eye supply-chain scan ./project \
  --sbom cyclonedx \
  --dependencies \
  --secrets \
  --report supply-chain.json
```

Pour Docker, Compose, Kubernetes et Terraform, analysez d’abord les fichiers de configuration et les manifests. Conservez l’SBOM avec le commit et l’environnement ayant produit le rapport. Une dépendance détectée dans un lockfile doit être vérifiée contre le graphe réellement utilisé et non seulement contre son nom.

## 13. Fuzzing et exploitation contrôlée

Le fuzzing et les commandes d’exploitation sont réservés aux laboratoires autorisés.

```bash
dark-eye fuzzing plan campaign-name --timeout-ms 1000 --memory-mb 256 --max-runtime 60
dark-eye fuzzing export-findings campaign-name
dark-eye exploit --help
```

Commencez par un plan. Définissez une limite de temps, une limite mémoire, une limite de fichiers et un dossier de sortie. Les crashs doivent être triés, dédupliqués et minimisés sans modifier la cible originale.

Les fonctions ROP, heap et templates de PoC produisent des éléments d’étude. Elles ne doivent pas être interprétées comme une autorisation d’exploitation contre un système réel.

## 14. Rapports, reprise et comparaison

Un rapport doit être conservé avec la cible, son hash, la version de dark-eye, les versions des outils et les paramètres importants.

```bash
dark-eye scan ./program --profile full --report ./reports/program.json
dark-eye scan ./program --resume ./reports/program-run
dark-eye reports compare ./reports/old.json ./reports/new.json --format md
dark-eye explain FINDING_ID --report ./reports/program.json
dark-eye summarize ./reports/program.json
dark-eye ask ./reports/program.json "Quels risques sont corroborés par plusieurs outils ?"
```

`--resume` réutilise uniquement les tâches terminées et identifiables. Après modification de la cible, du profil ou des versions d’outils, une nouvelle analyse complète est généralement préférable.

## 15. Résultats et qualité d’interprétation

| Élément | Question à poser |
|---|---|
| Sévérité | Quel est l’impact potentiel ? |
| Exploitabilité | Existe-t-il un chemin démontré ou seulement théorique ? |
| Corroboration | Plusieurs outils observent-ils le même fait ? |
| Provenance | Quel analyseur a produit le finding ? |
| Fallback | Une dépendance manquait-elle ? |
| Localisation | Le fichier, la fonction ou l’offset sont-ils vérifiables ? |
| Action | Quelle correction ou vérification est recommandée ? |

Un rapport de qualité distingue les observations, les hypothèses, les findings confirmés et les faux positifs. Les sorties IA sont des commentaires auxiliaires et ne remplacent pas les preuves produites par les analyseurs.

## 16. Données locales et confidentialité

Les rapports, caches, sessions et bases locales se trouvent généralement sous `~/.dark-eye/`. Les rapports peuvent contenir du code source, des secrets, des URLs internes et des données personnelles. Protégez les permissions du répertoire et définissez une politique de conservation.

Les variables d’environnement sont adaptées aux clés API :

```bash
export OPENAI_API_KEY='...'
```

Ne mettez jamais une clé dans `config.yaml`, dans une commande enregistrée ou dans un commit Git.

## 17. Dépannage

| Symptôme | Vérification |
|---|---|
| Outil externe absent | `dark-eye tools doctor --json-output` |
| Résultat `unsupported` | Installer l’outil ou utiliser le fallback indiqué |
| Runner refusé | Vérifier `unshare -n`, ou utiliser un laboratoire explicitement autorisé |
| Timeout | Réduire la cible ou augmenter la limite de manière documentée |
| Rapport incomplet | Examiner les statuts par tâche et relancer avec `--resume` |
| Couleurs absentes | Vérifier `DARK_EYE_NO_COLOR`, `--no-color` et le terminal |
| Job bloqué | Utiliser `jobs`, puis `stop JOB_ID` |
| Erreur d’installation | Créer un nouvel environnement virtuel et consulter `python --version` |

## 18. Références complémentaires

Le [modèle de fonctionnement](OPERATING_MODEL_v7.4.md) définit les concepts et les états. Le [manuel technique](MANUEL_TECHNIQUE_v7.2.md) décrit l’architecture historique et les modules internes. La [politique de sécurité](../SECURITY_AUDIT.md) présente les limites et les contrôles. Le [changelog](../CHANGELOG.md) liste les changements de version.

## Références

[1]: https://github.com/Durrell-229/r3con "Dépôt officiel dark-eye"
[2]: https://docs.python.org/3/library/subprocess.html "Documentation Python subprocess"
[3]: https://docs.python.org/3/library/venv.html "Documentation Python venv"
[4]: https://click.palletsprojects.com/ "Documentation Click"
[5]: https://rich.readthedocs.io/ "Documentation Rich"
