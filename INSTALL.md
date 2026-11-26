# Installation professionnelle - dark-eye v5.0.3

## PyPI (recommandé)

```bash
# Minimal - 100% offline, fonctionne sans rien
pip install dark-eye

# Avec analyse binaire (ELF/PE/Mach-O)
pip install "dark-eye[binary]"

# Firmware + reporting
pip install "dark-eye[firmware,reporting]"

# Full - tout inclus
pip install "dark-eye[full]"

# Vérifier
dark-eye --help
dark-eye --version
```

## pipx (isolation)

```bash
pipx install dark-eye
pipx install "dark-eye[full]"

# Upgrade
pipx upgrade dark-eye
```

## Docker (officiel)

```bash
# Pull
docker pull ghcr.io/nsaagent120-droid/dark-eye:latest

# Run
docker run --rm -it ghcr.io/nsaagent120-droid/dark-eye dark-eye --help

# Analyser un fichier local
docker run --rm -it -v $(pwd):/home/dark-eye/work ghcr.io/nsaagent120-droid/dark-eye dark-eye audit file /home/dark-eye/work/vuln.c

# Build local
make docker
docker run --rm -it dark-eye:latest --help
```

## Depuis les sources

```bash
git clone https://github.com/Durrell-229/r3con
cd dark-eye

# venv
python3 -m venv .venv
source .venv/bin/activate

# Install dev
make dev
# ou
pip install -e ".[dev,full]"

# Tests
make test
```

## Vérification post-install

```bash
dark-eye --help
dark-eye tools status
dark-eye audit file examples/vuln.c 2>/dev/null || echo "exemple manquant, test avec un fichier C"

# Benchmark (optionnel)
dark-eye benchmark ./test_binary --profile quick
```

## Mise à jour

```bash
pip install --upgrade "dark-eye[full]"
# ou
pipx upgrade dark-eye
```

## Désinstallation

```bash
pip uninstall dark-eye -y
# ou
pipx uninstall dark-eye
```

## Troubleshooting

- **capstone/lief manquant** : `pip install capstone lief` ou `pip install "dark-eye[binary]"`
- **yara** : `pip install yara-python` (nécessite libyara)
- **z3** : `pip install z3-solver`
- **Permission** : utilisez `--user` ou `pipx` ou venv

## Publication (maintainers)

```bash
# Bump version
make bump-patch   # 5.0.3 -> 5.0.4
make bump-minor   # 5.0.3 -> 5.1.0

# Build + check
make check-build

# Tag + push -> déclenche publish PyPI + Docker via GitHub Actions
git tag v5.0.4
git push origin v5.0.4

# Ou manuel
make publish        # PyPI
make publish-test   # TestPyPI
```
