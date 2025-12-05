#!/usr/bin/env python3
"""
CLI educativa para demonstrar fatoração RSA com um GNFS simplificado.

Uso típico (somente números pequenos, ex.: 64–96 bits):
    python break_rsa/cli_break.py gnfs-benchmark --bits 72 --verbose
"""

import argparse
import sys
import time
from pathlib import Path
from typing import Optional

# Garante que o pacote RSA local seja usado em vez de um eventual pacote 'rsa' instalado via pip
ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from rsa import generate_keypair  # type: ignore

from break_rsa.gnfs_toy import factor_gnfs_toy
from break_rsa.sage_gnfs import factor_with_sage


def cmd_gnfs_benchmark(args: argparse.Namespace) -> int:
    bits = args.bits
    degree = args.degree
    fb_bound = args.factor_base
    sieve_bound = args.sieve_bound
    timeout = args.timeout
    verbose = args.verbose

    if bits > 128:
        print(
            "[aviso] Este protótipo é educativo e só é prático para n muito pequenos "
            "(tipicamente <= 96 bits).",
            file=sys.stderr,
        )

    print(f"[benchmark] Gerando chave RSA de {bits} bits...")
    gen_start = time.perf_counter()
    keypair = generate_keypair(bit_length=bits)
    gen_elapsed = time.perf_counter() - gen_start
    n = keypair.n
    print(f"[benchmark] n bits={n.bit_length()} | geração: {gen_elapsed:.4f}s")

    print(
        f"[benchmark] Iniciando fatoração toy-GNFS (degree={degree}, "
        f"FB<={fb_bound}, sieve_bound={sieve_bound}, timeout={timeout}s)"
    )
    p, q, stats = factor_gnfs_toy(
        n,
        degree=degree,
        factor_base_bound=fb_bound,
        sieve_bound=sieve_bound,
        timeout=timeout,
        verbose=verbose,
    )

    print(f"[benchmark] relações: {stats['relations_found']} | tempo: {stats['elapsed']:.4f}s")
    print(f"[benchmark] status: {stats['message']}")

    if p and q:
        # Ordena para apresentação consistente
        if p > q:
            p, q = q, p
        print(f"[resultado] p={p} (bits={p.bit_length()})")
        print(f"[resultado] q={q} (bits={q.bit_length()})")
        print(f"[resultado] verificação: p*q == n ? {'sim' if p*q == n else 'não'}")
        return 0

    print("[resultado] Não foi possível fatorar com os parâmetros fornecidos.")
    return 1


def parse_bits_list(bits_list: str) -> list[int]:
    return [int(x.strip()) for x in bits_list.split(",") if x.strip()]


def cmd_gnfs_sage_benchmark(args: argparse.Namespace) -> int:
    bits_seq = parse_bits_list(args.bits_list)
    timeout = args.timeout
    sage_binary = args.sage_binary
    verbose = args.verbose
    save_json = args.save_json

    results = []

    print(f"[sage] Tamanhos alvo: {bits_seq}")
    for bits in bits_seq:
        print(f"\n[sage] Gerando chave RSA de {bits} bits...")
        gen_start = time.perf_counter()
        keypair = generate_keypair(bit_length=bits)
        gen_elapsed = time.perf_counter() - gen_start
        n = keypair.n
        print(f"[sage] n bits={n.bit_length()} | geração: {gen_elapsed:.4f}s")

        print(f"[sage] Fatorando com Sage (timeout={timeout}s, binário={sage_binary})...")
        try:
            factors, stats = factor_with_sage(n, timeout=timeout, sage_binary=sage_binary)
            ok = 1
            # Reconstrói produto
            prod = 1
            flat = []
            for p, e in factors:
                prod *= p ** e
                flat.extend([p] * e)
            success = prod == n and len(flat) >= 2 and all(f > 1 for f in flat)
            if verbose:
                print(f"[sage] fatores: {factors}")
            print(f"[sage] status: {stats['message']} | elapsed={stats['elapsed']}")
            print(f"[sage] verificação p1*p2*... == n ? {'sim' if success else 'não'}")
        except Exception as exc:
            ok = 0
            success = False
            stats = {"message": f"falha: {exc}", "elapsed": None, "method": "error"}
            factors = []
            print(f"[sage] erro: {exc}")

        results.append(
            {
                "bits_target": bits,
                "n_bits": n.bit_length(),
                "n": str(n),
                "factors": [(str(p), e) for p, e in factors],
                "success": success,
                "gen_time_s": gen_elapsed,
                "factor_time_s": stats.get("elapsed"),
                "method": stats.get("method"),
                "message": stats.get("message"),
            }
        )

    if save_json:
        import json

        with open(save_json, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2)
        print(f"\n[sage] Resultados salvos em {save_json}")

    return 0


def create_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="break_rsa",
        description="Demonstração educacional de fatoração RSA com toy-GNFS",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    parser_bench = subparsers.add_parser(
        "gnfs-benchmark", help="Gera uma chave RSA pequena e tenta fatorar n"
    )
    parser_bench.add_argument(
        "--bits",
        "-b",
        type=int,
        default=72,
        help="Tamanho em bits do módulo RSA a gerar (use valores pequenos: 48–96)",
    )
    parser_bench.add_argument(
        "--degree",
        "-d",
        type=int,
        default=3,
        help="Grau do polinômio x^d - n (padrão: 3)",
    )
    parser_bench.add_argument(
        "--factor-base",
        type=int,
        default=50,
        help="Limite superior da base de fatores (primos <= limite)",
    )
    parser_bench.add_argument(
        "--sieve-bound",
        type=int,
        default=300,
        help="Amplitude de busca em torno de n**(1/d) para coletar relações",
    )
    parser_bench.add_argument(
        "--timeout",
        type=float,
        default=10.0,
        help="Tempo máximo (s) para coletar relações e tentar fatoração",
    )
    parser_bench.add_argument(
        "--verbose",
        "-v",
        action="store_true",
        help="Mostra cada relação suave encontrada",
    )
    parser_bench.set_defaults(func=cmd_gnfs_benchmark)

    parser_sage = subparsers.add_parser(
        "gnfs-sage-benchmark",
        help="Gera chaves RSA e fatora n usando SageMath (GNFS completo do Sage)",
    )
    parser_sage.add_argument(
        "--bits-list",
        type=str,
        default="32,64,128,256,512",
        help="Lista de tamanhos em bits, separados por vírgula (padrão: 32,64,128,256,512)",
    )
    parser_sage.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="Timeout por fatoração (s) para o subprocesso do Sage. Use None para ilimitado.",
    )
    parser_sage.add_argument(
        "--sage-binary",
        type=str,
        default="sage",
        help="Caminho para o binário do Sage (padrão: 'sage').",
    )
    parser_sage.add_argument(
        "--save-json",
        type=str,
        default=None,
        help="Salva resultados em JSON no caminho especificado.",
    )
    parser_sage.add_argument(
        "--verbose",
        "-v",
        action="store_true",
        help="Mostra fatores encontrados para cada tamanho.",
    )
    parser_sage.set_defaults(func=cmd_gnfs_sage_benchmark)

    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = create_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())

