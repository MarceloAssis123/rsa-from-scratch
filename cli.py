#!/usr/bin/env python3
"""
CLI para o RSA Lab.

Interface de linha de comando para:
- Gerar pares de chaves RSA
- Encriptar mensagens
- Decriptar mensagens

Uso:
    python cli.py generate-keys --bits 1024 --output mykey.json
    python cli.py encrypt --key mykey.json --message "Hello, RSA!"
    python cli.py decrypt --key mykey.json --cipher "abc123 def456"
    
Ou como módulo:
    python -m cli generate-keys --bits 1024 --output mykey.json
"""

import argparse
import sys
from typing import Optional

from rsa import (
    generate_keypair,
    save_keypair_json,
    load_keypair_json,
    encrypt_text,
    decrypt_text,
)


def cmd_generate_keys(args: argparse.Namespace) -> int:
    """
    Comando para gerar um novo par de chaves RSA.
    
    Args:
        args: Argumentos parseados (bits, output, verbose)
        
    Returns:
        Código de saída (0 = sucesso)
    """
    bits = args.bits
    output = args.output
    verbose = args.verbose
    
    if verbose:
        print(f"Gerando par de chaves RSA com {bits} bits...")
    
    try:
        keypair = generate_keypair(bit_length=bits)
        save_keypair_json(keypair, output)
        
        if verbose:
            print(keypair.summary())
        
        print(f"Chaves salvas em: {output}")
        return 0
        
    except ValueError as e:
        print(f"Erro ao gerar chaves: {e}", file=sys.stderr)
        return 1
    except IOError as e:
        print(f"Erro ao salvar arquivo: {e}", file=sys.stderr)
        return 1


def cmd_encrypt(args: argparse.Namespace) -> int:
    """
    Comando para encriptar uma mensagem.
    
    Args:
        args: Argumentos parseados (key, message)
        
    Returns:
        Código de saída (0 = sucesso)
    """
    key_path = args.key
    message: Optional[str] = args.message
    
    # Se message não foi fornecida, lê de stdin
    if message is None:
        if sys.stdin.isatty():
            print("Digite a mensagem (Ctrl+D para finalizar):", file=sys.stderr)
        message = sys.stdin.read()
    
    if not message:
        print("Erro: mensagem vazia", file=sys.stderr)
        return 1
    
    try:
        keypair = load_keypair_json(key_path)
        ciphertext = encrypt_text(message, keypair)
        
        # Imprime o ciphertext (pode ser redirecionado)
        print(ciphertext)
        return 0
        
    except FileNotFoundError:
        print(f"Erro: arquivo de chave não encontrado: {key_path}", file=sys.stderr)
        return 1
    except ValueError as e:
        print(f"Erro ao encriptar: {e}", file=sys.stderr)
        return 1


def cmd_decrypt(args: argparse.Namespace) -> int:
    """
    Comando para decriptar uma mensagem.
    
    Args:
        args: Argumentos parseados (key, cipher)
        
    Returns:
        Código de saída (0 = sucesso)
    """
    key_path = args.key
    cipher: Optional[str] = args.cipher
    
    # Se cipher não foi fornecido, lê de stdin
    if cipher is None:
        if sys.stdin.isatty():
            print("Digite o ciphertext (Ctrl+D para finalizar):", file=sys.stderr)
        cipher = sys.stdin.read().strip()
    
    if not cipher:
        print("Erro: ciphertext vazio", file=sys.stderr)
        return 1
    
    try:
        keypair = load_keypair_json(key_path)
        plaintext = decrypt_text(cipher, keypair)
        
        # Imprime o texto decriptado
        print(plaintext)
        return 0
        
    except FileNotFoundError:
        print(f"Erro: arquivo de chave não encontrado: {key_path}", file=sys.stderr)
        return 1
    except ValueError as e:
        print(f"Erro ao decriptar: {e}", file=sys.stderr)
        return 1


def create_parser() -> argparse.ArgumentParser:
    """
    Cria o parser de argumentos da CLI.
    
    Returns:
        Parser configurado com todos os subcomandos
    """
    parser = argparse.ArgumentParser(
        prog="rsa_lab",
        description="RSA Lab - Implementação educacional do RSA em Python",
        epilog="AVISO: Esta implementação é apenas para fins educacionais!"
    )
    
    subparsers = parser.add_subparsers(
        title="comandos",
        description="comandos disponíveis",
        dest="command",
        required=True
    )
    
    # Subcomando: generate-keys
    parser_genkeys = subparsers.add_parser(
        "generate-keys",
        help="Gera um novo par de chaves RSA",
        description="Gera um par de chaves RSA (pública e privada) e salva em JSON"
    )
    parser_genkeys.add_argument(
        "--bits", "-b",
        type=int,
        default=1024,
        help="Tamanho em bits do módulo n (padrão: 1024)"
    )
    parser_genkeys.add_argument(
        "--output", "-o",
        type=str,
        default="keypair.json",
        help="Arquivo de saída para as chaves (padrão: keypair.json)"
    )
    parser_genkeys.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Mostra informações detalhadas sobre as chaves geradas"
    )
    parser_genkeys.set_defaults(func=cmd_generate_keys)
    
    # Subcomando: encrypt
    parser_encrypt = subparsers.add_parser(
        "encrypt",
        help="Encripta uma mensagem",
        description="Encripta uma mensagem usando a chave pública RSA"
    )
    parser_encrypt.add_argument(
        "--key", "-k",
        type=str,
        required=True,
        help="Arquivo JSON contendo o par de chaves"
    )
    parser_encrypt.add_argument(
        "--message", "-m",
        type=str,
        default=None,
        help="Mensagem a ser encriptada (ou lê de stdin se omitido)"
    )
    parser_encrypt.set_defaults(func=cmd_encrypt)
    
    # Subcomando: decrypt
    parser_decrypt = subparsers.add_parser(
        "decrypt",
        help="Decripta uma mensagem",
        description="Decripta uma mensagem usando a chave privada RSA"
    )
    parser_decrypt.add_argument(
        "--key", "-k",
        type=str,
        required=True,
        help="Arquivo JSON contendo o par de chaves"
    )
    parser_decrypt.add_argument(
        "--cipher", "-c",
        type=str,
        default=None,
        help="Ciphertext em hexadecimal (ou lê de stdin se omitido)"
    )
    parser_decrypt.set_defaults(func=cmd_decrypt)
    
    return parser


def main() -> int:
    """
    Ponto de entrada principal da CLI.
    
    Returns:
        Código de saída para o sistema operacional
    """
    parser = create_parser()
    args = parser.parse_args()
    
    # Executa o comando apropriado
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())

