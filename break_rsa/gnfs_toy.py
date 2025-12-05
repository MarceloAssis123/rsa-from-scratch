"""
Protótipo educacional de GNFS (extremamente simplificado) em Python puro.

⚠️ Aviso importante
- Este código NÃO é uma implementação completa de GNFS.
- Funciona apenas para módulos muito pequenos (típico: 40–96 bits).
- Serve para fins didáticos: mostra as etapas conceituais (polinômio,
  peneira com base de fatores, dependência linear mod 2, extração de
  fatores via gcd).

Abordagem simplificada:
1) Polinômio f(x) = x^d - n (d pequeno, padrão 3).
2) Coletamos valores ao redor de m = round(n ** (1/d)).
3) Procuramos pares (racional = a, algébrico = f(a)) que sejam B-suaves
   em uma base de fatores pequena.
4) Montamos uma matriz de paridades (racional || algébrico) mod 2.
5) Buscamos uma dependência linear; se achada, reconstruímos raízes
   quadradas e tentamos gcd para obter fatores.

Limitações:
- Não usa peneira real de campo de números, não há filtragem elaborada.
- Apenas divide por primos pequenos; qualquer resto > 1 invalida a linha.
- Pode falhar ou demorar mesmo para números de 80–96 bits.
"""

from __future__ import annotations

import math
import time
from collections import defaultdict
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple

from rsa.math_utils import gcd


@dataclass
class Relation:
    """Relação suave em ambas as normas."""

    a: int
    rational: int
    algebraic: int
    rational_exp: Dict[int, int]
    algebraic_exp: Dict[int, int]


def primes_up_to(limit: int) -> List[int]:
    """Gera primos até `limit` via crivo simples."""
    if limit < 2:
        return []
    sieve = [True] * (limit + 1)
    sieve[0:2] = [False, False]
    for p in range(2, int(limit**0.5) + 1):
        if sieve[p]:
            step = p
            start = p * p
            sieve[start : limit + 1 : step] = [False] * ((limit - start) // step + 1)
    return [i for i, is_p in enumerate(sieve) if is_p]


def factor_over_base(value: int, base_primes: Sequence[int]) -> Tuple[Dict[int, int], bool]:
    """
    Fatora |value| sobre a base de fatores; inclui o sinal como fator -1.
    Retorna (expoentes, eh_suave).
    """
    if value == 0:
        return {}, False

    remaining = abs(value)
    exponents: Dict[int, int] = defaultdict(int)

    # sinal conta como fator -1
    if value < 0:
        exponents[-1] += 1

    for p in base_primes:
        if p == -1:
            continue
        while remaining % p == 0:
            remaining //= p
            exponents[p] += 1
        if remaining == 1:
            break

    smooth = remaining == 1
    return exponents, smooth


def parity_vector(exp: Dict[int, int], primes: Sequence[int]) -> List[int]:
    """Converte expoentes em vetor de paridades mod 2 seguindo a ordem de `primes`."""
    return [exp.get(p, 0) % 2 for p in primes]


def gaussian_dependency(matrix: List[List[int]]) -> Optional[List[int]]:
    """
    Encontra uma dependência linear (vetor nulo) mod 2.
    Retorna índices das linhas que formam a dependência ou None.
    """
    if not matrix:
        return None

    rows = len(matrix)
    cols = len(matrix[0])

    # Matrizes de trabalho
    mat = [row[:] for row in matrix]
    identity = [[1 if i == j else 0 for i in range(rows)] for j in range(rows)]

    r = 0
    for c in range(cols):
        pivot = None
        for rr in range(r, rows):
            if mat[rr][c] == 1:
                pivot = rr
                break
        if pivot is None:
            continue

        # Troca linha
        mat[r], mat[pivot] = mat[pivot], mat[r]
        identity[r], identity[pivot] = identity[pivot], identity[r]

        # Zera outras linhas na coluna c
        for rr in range(rows):
            if rr != r and mat[rr][c] == 1:
                mat[rr] = [a ^ b for a, b in zip(mat[rr], mat[r])]
                identity[rr] = [a ^ b for a, b in zip(identity[rr], identity[r])]
        r += 1

    # Linha nula -> combinação das identidades dá dependência
    for rr in range(rows):
        if all(v == 0 for v in mat[rr]):
            return [i for i, val in enumerate(identity[rr]) if val == 1]

    return None


def rebuild_sqrt(exp: Dict[int, int]) -> int:
    """Reconstrói a raiz quadrada inteira a partir de expoentes (todos pares)."""
    acc = 1
    for p, e in exp.items():
        if p == -1:
            continue  # sinal ignorado na raiz quadrada
        acc *= p ** (e // 2)
    return acc


def merge_exponents(
    rels: Sequence[Relation],
    indices: Sequence[int],
) -> Tuple[Dict[int, int], Dict[int, int]]:
    """Soma expoentes de um conjunto de relações (racional, algébrico)."""
    rat: Dict[int, int] = defaultdict(int)
    alg: Dict[int, int] = defaultdict(int)
    for i in indices:
        rel = rels[i]
        for p, e in rel.rational_exp.items():
            rat[p] += e
        for p, e in rel.algebraic_exp.items():
            alg[p] += e
    return rat, alg


def factor_gnfs_toy(
    n: int,
    *,
    degree: int = 3,
    factor_base_bound: int = 50,
    sieve_bound: int = 300,
    max_relations: Optional[int] = None,
    timeout: float = 10.0,
    verbose: bool = False,
) -> Tuple[Optional[int], Optional[int], dict]:
    """
    Tenta fatorar n usando um GNFS extremamente simplificado.

    Returns:
        (p, q, stats) – p e q são fatores (ou None), stats traz dados da execução.
    """
    start = time.perf_counter()
    stats = {
        "relations_found": 0,
        "elapsed": 0.0,
        "message": "",
    }

    if n <= 1 or n % 2 == 0:
        stats["message"] = "n inválido ou par"
        return None, None, stats

    fb_primes = primes_up_to(factor_base_bound)
    fb_with_sign = [-1] + fb_primes
    if max_relations is None:
        max_relations = max(10, 2 * len(fb_primes) + 5)

    center = int(round(n ** (1 / degree)))
    relations: List[Relation] = []

    def maybe_log(msg: str) -> None:
        if verbose:
            print(msg)

    maybe_log(f"[toy-gnfs] n bits={n.bit_length()} | degree={degree} | FB<= {factor_base_bound}")

    offset = 0
    while len(relations) < max_relations:
        if offset > sieve_bound:
            break
        if time.perf_counter() - start > timeout:
            break

        for sign in (1, -1):
            a = center + sign * offset
            if a <= 1:
                continue

            rational = a
            algebraic = a**degree - n

            rat_exp, rat_ok = factor_over_base(rational, fb_with_sign)
            alg_exp, alg_ok = factor_over_base(algebraic, fb_with_sign)

            if rat_ok and alg_ok:
                relations.append(
                    Relation(
                        a=a,
                        rational=rational,
                        algebraic=algebraic,
                        rational_exp=rat_exp,
                        algebraic_exp=alg_exp,
                    )
                )
                maybe_log(
                    f"[toy-gnfs] relação {len(relations)}: a={a} | "
                    f"rat={rational} | alg={algebraic}"
                )
                if len(relations) >= max_relations:
                    break

        offset += 1

    stats["relations_found"] = len(relations)

    if len(relations) < len(fb_primes) + 1:
        stats["elapsed"] = time.perf_counter() - start
        stats["message"] = "Relações insuficientes ou timeout."
        return None, None, stats

    # Monta matriz de paridades: [racional | algébrico]
    matrix: List[List[int]] = []
    for rel in relations:
        row = parity_vector(rel.rational_exp, fb_with_sign) + parity_vector(
            rel.algebraic_exp, fb_with_sign
        )
        matrix.append(row)

    dependency = gaussian_dependency(matrix)
    if not dependency:
        stats["elapsed"] = time.perf_counter() - start
        stats["message"] = "Nenhuma dependência encontrada."
        return None, None, stats

    rat_exp, alg_exp = merge_exponents(relations, dependency)
    sqrt_r = rebuild_sqrt(rat_exp)
    sqrt_a = rebuild_sqrt(alg_exp)

    x = sqrt_r % n
    y = sqrt_a % n
    if x == y or x == 0 or y == 0:
        stats["elapsed"] = time.perf_counter() - start
        stats["message"] = "Congruência degenerada."
        return None, None, stats

    p = gcd(abs(x - y), n)
    q = n // p if p and p != 0 else None

    stats["elapsed"] = time.perf_counter() - start

    if p and q and p not in (1, n) and q not in (1, n) and p * q == n:
        stats["message"] = "Fatoração encontrada (toy GNFS)."
        return int(p), int(q), stats

    stats["message"] = "Falha ao extrair fatores."
    return None, None, stats


__all__ = ["factor_gnfs_toy"]

