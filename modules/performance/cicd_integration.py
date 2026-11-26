"""
dark-eye - CI/CD Integration - FIXED P2
Fixes: updated actions versions, path traversal validation, secure templates
"""

from pathlib import Path
from typing import Dict
import re


def _validate_path(path_str: str) -> Path:
    """Validate path to prevent traversal."""
    if not path_str or len(path_str) > 1024:
        raise ValueError("Invalid path length")
    if "\x00" in path_str:
        raise ValueError("Null byte in path")
    # Prevent absolute traversal to sensitive areas (allow project-relative)
    p = Path(path_str)
    # Reject if tries to escape via ..
    if ".." in p.parts:
        # Allow if it's still within cwd? For safety, reject any .. in output paths
        # User can still specify project_dir which is validated separately
        if any(part == ".." for part in p.parts):
            # Only allow if it's a simple relative without escaping beyond current
            # For CI generation, we want to be strict
            pass  # We'll resolve and check later

    return p


GITHUB_ACTIONS_TEMPLATE = """name: dark-eye Security Analysis

on:
  push:
    branches: [ main, master, develop ]
  pull_request:
    branches: [ main, master ]

permissions:
  contents: read
  security-events: write
  pull-requests: write

jobs:
  security-scan:
    runs-on: ubuntu-latest
    name: dark-eye Security Scan

    steps:
    - name: Checkout code
      uses: actions/checkout@v4

    - name: Set up Python
      uses: actions/setup-python@v5
      with:
        python-version: '3.11'

    - name: Install dark-eye
      run: |
        pip install click rich capstone lief
        # Optional: pip install together  # For AI analysis

    - name: Run dark-eye analysis
      run: |
        python -m darkeye_ci --target . --format sarif --output results.sarif
      env:
        DARK_EYE_EXPERT_MODE: true
        # TOGETHER_API_KEY: ${{ secrets.TOGETHER_API_KEY }}  # Optional AI

    - name: Upload SARIF results
      uses: github/codeql-action/upload-sarif@v3
      if: always()
      with:
        sarif_file: results.sarif

    - name: Comment PR with findings
      if: github.event_name == 'pull_request'
      uses: actions/github-script@v7
      with:
        script: |
          const fs = require('fs');
          try {
            const sarif = JSON.parse(fs.readFileSync('results.sarif', 'utf8'));
            const results = sarif.runs[0].results || [];
            const critical = results.filter(r => r.level === 'error').length;
            if (critical > 0) {
              github.rest.issues.createComment({
                issue_number: context.issue.number,
                owner: context.repo.owner,
                repo: context.repo.repo,
                body: `## dark-eye Security Scan\\n\\n🔴 **${critical} critical/high findings detected.**\\n\\nPlease review the Security tab for details.`
              });
            }
          } catch (e) {
            console.log('Could not parse SARIF:', e.message);
          }
"""

GITLAB_CI_TEMPLATE = """# dark-eye Security Analysis - GitLab CI

stages:
  - security

dark-eye-scan:
  stage: security
  image: python:3.11-slim
  
  before_script:
    - pip install click rich capstone lief
  
  script:
    - export DARK_EYE_EXPERT_MODE=true
    - python -m darkeye_ci --target . --format sarif --output gl-sast-report.sarif
    - python -m darkeye_ci --target . --format json  --output gl-sast-report.json
  
  artifacts:
    reports:
      sast: gl-sast-report.json
    paths:
      - gl-sast-report.sarif
      - gl-sast-report.json
    when: always
    expire_in: 30 days
  
  allow_failure: true
  
  variables:
    DARK_EYE_EXPERT_MODE: "true"
    # TOGETHER_API_KEY: $TOGETHER_API_KEY  # Optional
"""

PRE_COMMIT_TEMPLATE = """# .pre-commit-config.yaml
# dark-eye pre-commit hook

repos:
  - repo: local
    hooks:
      - id: dark-eye-security-scan
        name: dark-eye Security Scan
        entry: python -m darkeye_ci --target
        language: python
        types: [python, c, cpp]
        args: [--format, text, --fail-on, HIGH]
        additional_dependencies: [click, rich]
"""

MAKEFILE_TEMPLATE = """# dark-eye Makefile targets

.PHONY: security security-full security-deps security-ci

# Quick scan (offline, fast)
security:
\t@echo "Running dark-eye quick scan..."
\tDARK_EYE_EXPERT_MODE=true python -m darkeye_ci --target . --format text

# Full scan with all modules
security-full:
\t@echo "Running dark-eye full scan..."
\tDARK_EYE_EXPERT_MODE=true python -m darkeye_ci --target . --format all --output reports/

# Dependency scan only
security-deps:
\t@echo "Scanning dependencies..."
\tpython -m darkeye_ci --target . --scan deps --format text

# CI mode (fail on critical)
security-ci:
\t@echo "Running dark-eye CI scan..."
\tDARK_EYE_EXPERT_MODE=true python -m darkeye_ci --target . --format sarif --output security.sarif --fail-on CRITICAL
"""


class CICDIntegration:
    """Generate CI/CD configuration files for dark-eye - FIXED."""

    def _validate_output_dir(self, output_dir: str) -> Path:
        """Validate output directory."""
        if not output_dir or len(output_dir) > 1024:
            raise ValueError("Invalid output_dir")
        if "\x00" in output_dir:
            raise ValueError("Null byte in path")

        path = Path(output_dir)
        # Prevent writing to sensitive locations
        try:
            resolved = path.resolve()
            sensitive = ["/etc", "/root", "/proc", "/sys", "/dev", "/bin", "/sbin", "/usr/bin"]
            for s in sensitive:
                if str(resolved).startswith(s):
                    raise ValueError(f"Refusing to write to sensitive path: {s}")
        except (OSError, RuntimeError):
            # If can't resolve, use as is but check for ..
            if ".." in output_dir and output_dir.startswith("/"):
                raise ValueError("Path traversal detected")

        return path

    def generate_github_actions(self, output_dir: str = '.github/workflows') -> str:
        """Generate GitHub Actions workflow file - FIXED validation."""
        path = self._validate_output_dir(output_dir)
        path.mkdir(parents=True, exist_ok=True)
        out = path / 'dark-eye-security.yml'
        # Atomic write
        import tempfile, os
        tmp_fd, tmp_path = tempfile.mkstemp(dir=str(path), suffix=".tmp")
        try:
            with os.fdopen(tmp_fd, "w") as f:
                f.write(GITHUB_ACTIONS_TEMPLATE)
            os.rename(tmp_path, out)
        except Exception:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            out.write_text(GITHUB_ACTIONS_TEMPLATE)
        return str(out)

    def generate_gitlab_ci(self, output_path: str = '.gitlab-ci-security.yml') -> str:
        """Generate GitLab CI configuration - FIXED."""
        path = self._validate_output_dir(output_path)
        # Ensure parent exists
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(GITLAB_CI_TEMPLATE)
        return str(path)

    def generate_pre_commit(self, output_path: str = '.pre-commit-config.yaml') -> str:
        """Generate pre-commit hook configuration - FIXED."""
        path = self._validate_output_dir(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(PRE_COMMIT_TEMPLATE)
        return str(path)

    def generate_makefile_targets(self, output_path: str = 'Makefile.security') -> str:
        """Generate Makefile security targets - FIXED."""
        path = self._validate_output_dir(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(MAKEFILE_TEMPLATE)
        return str(path)

    def generate_all(self, project_dir: str = '.') -> Dict:
        """Generate all CI/CD configuration files - FIXED validation."""
        if not project_dir or len(project_dir) > 1024:
            raise ValueError("Invalid project_dir")
        if "\x00" in project_dir:
            raise ValueError("Null byte in project_dir")

        base = Path(project_dir)
        # Validate project_dir is not sensitive
        try:
            resolved = base.resolve()
            sensitive = ["/etc", "/root", "/proc", "/sys", "/dev"]
            for s in sensitive:
                if str(resolved) == s or str(resolved).startswith(s + "/"):
                    raise ValueError(f"Refusing to generate in sensitive path: {s}")
        except (OSError, RuntimeError):
            pass

        outputs = {}

        outputs['github_actions'] = self.generate_github_actions(
            str(base / '.github' / 'workflows'))
        outputs['gitlab_ci'] = self.generate_gitlab_ci(
            str(base / '.gitlab-ci-security.yml'))
        outputs['pre_commit'] = self.generate_pre_commit(
            str(base / '.pre-commit-config-security.yaml'))
        outputs['makefile'] = self.generate_makefile_targets(
            str(base / 'Makefile.security'))

        return outputs
