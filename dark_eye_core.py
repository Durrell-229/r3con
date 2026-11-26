"""dark_eye_core — noyau Dark-Eye pour le pipeline batch.

Fournit la classe ``DarkEye`` attendue par ``modules/performance/batch_pipeline.py``.
Le module s'appuie sur les analyseurs existants du projet (``core.ai_engine``)
pour rester cohérent avec le reste du codebase.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

try:  # pragma: no cover - dépendance optionnelle selon l'environnement
    from core.ai_engine import AIEngine
except Exception:  # pragma: no cover - AIEngine peut être indisponible hors contexte
    AIEngine = None  # type: ignore[assignment]


class DarkEye:
    """Interface simplifiée pour l'analyse de code source.

    ``analyze_source`` retourne un dictionnaire contenant au moins une clé
    ``findings`` (liste de dictionnaires de constats), compatible avec le
    contrat utilisé par :class:`BatchPipeline`.
    """

    def __init__(self, verbose: bool = False, **kwargs: Any):
        self.verbose = verbose
        self._ai = AIEngine() if AIEngine is not None else None

    def analyze_source(
        self,
        code: str,
        filename: str = "",
        save_to_db: bool = True,
        lang: Optional[str] = None,
        focus: str = "all",
        depth: str = "deep",
    ) -> Dict[str, Any]:
        """Analyser une chaîne de code source.

        Returns:
            Dict avec ``findings`` (liste), ``filename``, ``status``.
        """
        findings: List[Dict[str, Any]] = []
        status = "ok"

        if self._ai is not None:
            try:
                raw = self._ai.audit_code(
                    code, lang=lang or "c", focus=focus, depth=depth
                )
                if isinstance(raw, list):
                    findings = [
                        item if isinstance(item, dict) else {"description": str(item)}
                        for item in raw
                    ]
            except Exception as exc:  # pragma: no cover - fallback défensif
                status = "error"
                findings = [{"type": "analysis-error", "description": str(exc)}]
        else:
            status = "unavailable"
            findings = [
                {
                    "type": "ai-unavailable",
                    "description": "core.ai_engine n'est pas importable dans cet environnement.",
                }
            ]

        if save_to_db:
            # Pas de persistance réelle dans le noyau léger ; le flag est accepté
            # pour la compatibilité avec l'interface attendue par batch_pipeline.
            pass

        return {
            "status": status,
            "filename": filename or "<input>",
            "findings": findings,
            "count": len(findings),
        }
