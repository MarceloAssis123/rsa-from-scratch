"""
Integração com SageMath para fatoração (usa GNFS quando aplicável).

Requisitos:
- SageMath instalado e acessível pelo binário `sage`
- Ou execução dentro do runtime do Sage (import sageall funciona)

Função principal:
- factor_with_sage(n, timeout=None, sage_binary=\"sage\")
  Retorna (fatores, stats) onde fatores é lista de (p, exp).
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import time
from typing import List, Optional, Sequence, Tuple


def _can_import_sageall() -> bool:
    try:
        import sage.all as sageall # type: ignore
    except Exception:
        return False
    return True


def _factor_inside_sage(n: int) -> Tuple[List[Tuple[int, int]], float]:
    import sage.all as sageall # type: ignore

    t0 = time.perf_counter()
    fac = sageall.factor(n)
    elapsed = time.perf_counter() - t0
    factors: List[Tuple[int, int]] = [(int(term[0]), int(term[1])) for term in fac]
    return factors, elapsed


def _factor_via_subprocess(n: int, timeout: Optional[float], sage_binary: str) -> Tuple[List[Tuple[int, int]], float, str]:
    script = f"""
import json, time
from sageall import factor
n = int({n})
t0 = time.perf_counter()
fac = factor(n)
elapsed = time.perf_counter() - t0
res = [(int(term[0]), int(term[1])) for term in fac]
print(json.dumps({{"factors": res, "elapsed": elapsed}}))
"""
    start = time.perf_counter()
    proc = subprocess.run(
        [sage_binary, "-python", "-"],
        input=script,
        text=True,
        capture_output=True,
        timeout=timeout,
    )
    wall = time.perf_counter() - start
    if proc.returncode != 0:
        raise RuntimeError(f"Sage subprocess falhou (code {proc.returncode}): {proc.stderr.strip()}")
    try:
        data = json.loads(proc.stdout.strip())
        factors = [(int(p), int(e)) for p, e in data["factors"]]
        elapsed_internal = float(data.get("elapsed", wall))
        return factors, elapsed_internal, f"wall={wall:.4f}s"
    except Exception as exc:  # pragma: no cover
        raise RuntimeError(f"Falha ao parsear saída do Sage: {proc.stdout!r}") from exc


def factor_with_sage(
    n: int,
    *,
    timeout: Optional[float] = None,
    sage_binary: str = "sage",
) -> Tuple[List[Tuple[int, int]], dict]:
    """
    Fatora n usando SageMath. Retorna (fatores, stats).

    - Se rodando dentro do Sage, usa API direta.
    - Caso contrário, chama o binário `sage -python -`.
    """
    stats = {
        "elapsed": None,
        "method": None,
        "message": "",
    }

    if n <= 1:
        raise ValueError("n deve ser > 1")

    # Caminho 1: runtime Sage disponível
    if _can_import_sageall():
        factors, elapsed = _factor_inside_sage(n)
        stats["elapsed"] = elapsed
        stats["method"] = "sage_runtime"
        stats["message"] = "Fatoração via API Sage (runtime)."
        return factors, stats

    # Caminho 2: subprocess
    if not shutil.which(sage_binary):
        raise RuntimeError("Binário 'sage' não encontrado. Instale SageMath ou ajuste sage_binary.")

    factors, elapsed_internal, note = _factor_via_subprocess(n, timeout, sage_binary)
    stats["elapsed"] = elapsed_internal
    stats["method"] = "sage_subprocess"
    stats["message"] = f"Fatoração via subprocesso ({note})."
    return factors, stats


__all__ = ["factor_with_sage"]

