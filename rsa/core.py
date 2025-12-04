"""
Funções principais de criptografia RSA.

Este módulo fornece as funções de alto nível para encriptar e decriptar:
- Inteiros (operação matemática básica do RSA)
- Texto (usando codificação em blocos)

AVISO DE SEGURANÇA:
Esta implementação é apenas para fins educacionais!
NÃO use em produção porque:
1. Não implementa padding seguro (como OAEP ou PKCS#1 v1.5)
2. É vulnerável a diversos ataques criptográficos
3. Não foi auditada por especialistas em segurança

Para aplicações reais, use bibliotecas como `cryptography` ou `PyCryptodome`.
"""

from .math_utils import mod_exp
from .keys import RSAKeyPair
from .codec import (
    encode_text_to_ints,
    decode_ints_to_text,
    cipher_blocks_to_hex,
    hex_to_cipher_blocks,
)


def encrypt_int(m: int, e: int, n: int) -> int:
    """
    Encripta um inteiro usando RSA.
    
    A operação fundamental do RSA:
        c = m^e mod n
    
    Onde:
        m = mensagem (inteiro) a ser encriptada
        e = expoente público
        n = módulo RSA
        c = texto cifrado (ciphertext)
    
    Args:
        m: Mensagem como inteiro (deve ser 0 <= m < n)
        e: Expoente público
        n: Módulo RSA
        
    Returns:
        Texto cifrado como inteiro
        
    Raises:
        ValueError: Se m >= n ou m < 0
        
    Examples:
        >>> # Exemplo com números pequenos (apenas ilustrativo)
        >>> # p=61, q=53, n=3233, e=17, d=2753
        >>> encrypt_int(65, 17, 3233)
        2790
    """
    if m < 0:
        raise ValueError(f"m deve ser não-negativo, mas m = {m}")
    
    if m >= n:
        raise ValueError(
            f"m deve ser menor que n para criptografia RSA. "
            f"m = {m}, n = {n}"
        )
    
    # c = m^e mod n
    return mod_exp(m, e, n)


def decrypt_int(c: int, d: int, n: int) -> int:
    """
    Decripta um inteiro usando RSA.
    
    A operação de decriptação:
        m = c^d mod n
    
    Onde:
        c = texto cifrado (ciphertext)
        d = expoente privado
        n = módulo RSA
        m = mensagem original
    
    TEORIA:
    A decriptação funciona porque:
        c^d = (m^e)^d = m^(e*d) mod n
        
    Como e*d ≡ 1 (mod φ(n)), temos e*d = 1 + k*φ(n) para algum k.
    
    Pelo Teorema de Euler: m^φ(n) ≡ 1 (mod n) para gcd(m,n) = 1
    
    Então: m^(e*d) = m^(1 + k*φ(n)) = m * (m^φ(n))^k ≡ m * 1 ≡ m (mod n)
    
    Args:
        c: Texto cifrado como inteiro (deve ser 0 <= c < n)
        d: Expoente privado
        n: Módulo RSA
        
    Returns:
        Mensagem original como inteiro
        
    Raises:
        ValueError: Se c >= n ou c < 0
        
    Examples:
        >>> # Continuando o exemplo anterior
        >>> decrypt_int(2790, 2753, 3233)
        65
    """
    if c < 0:
        raise ValueError(f"c deve ser não-negativo, mas c = {c}")
    
    if c >= n:
        raise ValueError(
            f"c deve ser menor que n. "
            f"c = {c}, n = {n}"
        )
    
    # m = c^d mod n
    return mod_exp(c, d, n)


def encrypt_text(message: str, keypair: RSAKeyPair) -> str:
    """
    Encripta uma mensagem de texto usando RSA.
    
    O fluxo completo:
    1. Texto (str) -> Bytes (UTF-8)
    2. Bytes -> Blocos de inteiros (cada < n)
    3. Para cada bloco m: c = m^e mod n
    4. Blocos cifrados -> String hexadecimal
    
    A saída é uma string hexadecimal legível que pode ser
    transmitida ou armazenada.
    
    Args:
        message: Mensagem de texto a ser encriptada
        keypair: Par de chaves RSA (usa n e e)
        
    Returns:
        Texto cifrado em formato hexadecimal (blocos separados por espaço)
        
    Examples:
        >>> kp = generate_keypair(512)
        >>> ciphertext = encrypt_text("Hello, RSA!", kp)
        >>> isinstance(ciphertext, str)
        True
        >>> " " in ciphertext or len(ciphertext) > 0  # Múltiplos blocos ou um bloco
        True
    """
    n, e = keypair.public_key
    
    # Converte texto para blocos de inteiros
    plaintext_blocks = encode_text_to_ints(message, n)
    
    # Encripta cada bloco
    ciphertext_blocks = [encrypt_int(block, e, n) for block in plaintext_blocks]
    
    # Converte para representação hexadecimal
    return cipher_blocks_to_hex(ciphertext_blocks)


def decrypt_text(ciphertext: str, keypair: RSAKeyPair) -> str:
    """
    Decripta uma mensagem de texto usando RSA.
    
    O fluxo completo (inverso de encrypt_text):
    1. String hexadecimal -> Blocos de inteiros cifrados
    2. Para cada bloco c: m = c^d mod n
    3. Blocos de inteiros -> Bytes
    4. Bytes -> Texto (UTF-8)
    
    Args:
        ciphertext: Texto cifrado em formato hexadecimal
        keypair: Par de chaves RSA (usa n e d)
        
    Returns:
        Mensagem de texto original
        
    Raises:
        ValueError: Se o ciphertext for inválido ou não decodificar para UTF-8
        
    Examples:
        >>> kp = generate_keypair(512)
        >>> original = "Olá, RSA! 🔐"
        >>> ciphertext = encrypt_text(original, kp)
        >>> decrypt_text(ciphertext, kp) == original
        True
    """
    n, d = keypair.private_key
    
    # Converte hexadecimal para blocos de inteiros
    ciphertext_blocks = hex_to_cipher_blocks(ciphertext)
    
    # Decripta cada bloco
    plaintext_blocks = [decrypt_int(block, d, n) for block in ciphertext_blocks]
    
    # Converte blocos de inteiros de volta para texto
    return decode_ints_to_text(plaintext_blocks, n)

