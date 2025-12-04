"""
RSA Lab - Implementação educacional do algoritmo RSA em Python puro.

Este pacote fornece uma implementação completa do RSA para fins didáticos,
incluindo geração de chaves, criptografia/descriptografia e utilitários matemáticos.

AVISO: Esta implementação é apenas para estudo. Não use em produção!
"""

from .math_utils import (
    gcd,
    extended_gcd,
    mod_inverse,
    mod_exp,
    is_probable_prime,
    generate_prime,
)
from .keys import RSAKeyPair, generate_keypair, save_keypair_json, load_keypair_json
from .codec import (
    encode_text_to_ints,
    decode_ints_to_text,
    cipher_blocks_to_hex,
    hex_to_cipher_blocks,
)
from .core import encrypt_int, decrypt_int, encrypt_text, decrypt_text

__all__ = [
    # math_utils
    "gcd",
    "extended_gcd",
    "mod_inverse",
    "mod_exp",
    "is_probable_prime",
    "generate_prime",
    # keys
    "RSAKeyPair",
    "generate_keypair",
    "save_keypair_json",
    "load_keypair_json",
    # codec
    "encode_text_to_ints",
    "decode_ints_to_text",
    "cipher_blocks_to_hex",
    "hex_to_cipher_blocks",
    # core
    "encrypt_int",
    "decrypt_int",
    "encrypt_text",
    "decrypt_text",
]

__version__ = "1.0.0"

