"""
Codificação e decodificação para RSA.

Este módulo lida com a conversão entre diferentes representações de dados:
- Texto (string) <-> Bytes (UTF-8)
- Bytes <-> Inteiros (para criptografia RSA)
- Blocos de inteiros <-> Representação hexadecimal legível

O RSA opera sobre inteiros menores que n, então mensagens longas precisam
ser divididas em blocos.
"""

from typing import List


def encode_text_to_ints(message: str, n: int) -> List[int]:
    """
    Converte uma mensagem de texto em uma lista de inteiros para criptografia RSA.
    
    O processo:
    1. Converte a string para bytes usando UTF-8
    2. Calcula o tamanho máximo de cada bloco (deve ser < n)
    3. Divide os bytes em blocos
    4. Converte cada bloco para um inteiro
    
    O tamanho máximo do bloco é calculado como:
        max_block_bits = n.bit_length() - 1  (garante m < n)
        max_block_bytes = max_block_bits // 8
    
    Args:
        message: A mensagem de texto a ser codificada
        n: O módulo RSA (define o tamanho máximo dos blocos)
        
    Returns:
        Lista de inteiros, cada um representando um bloco da mensagem
        
    Raises:
        ValueError: Se n for muito pequeno para codificar pelo menos 1 byte
        
    Examples:
        >>> blocks = encode_text_to_ints("Hello", 2**64)
        >>> len(blocks) == 1
        True
        >>> all(b < 2**64 for b in blocks)
        True
    """
    if n < 256:
        raise ValueError(
            f"n deve ser >= 256 para codificar pelo menos 1 byte, mas n = {n}"
        )
    
    # Converte texto para bytes UTF-8
    message_bytes = message.encode("utf-8")
    
    if len(message_bytes) == 0:
        return []
    
    # Calcula o tamanho máximo de cada bloco em bytes
    # Usamos n.bit_length() - 1 para garantir que o valor do bloco < n
    max_block_bits = n.bit_length() - 1
    max_block_bytes = max_block_bits // 8
    
    if max_block_bytes < 1:
        raise ValueError(
            f"n é muito pequeno: n.bit_length() = {n.bit_length()}, "
            "precisa de pelo menos 9 bits para 1 byte por bloco"
        )
    
    # Divide os bytes em blocos
    blocks = []
    for i in range(0, len(message_bytes), max_block_bytes):
        block_bytes = message_bytes[i:i + max_block_bytes]
        
        # Converte bytes para inteiro (big-endian)
        # int.from_bytes interpreta os bytes como um número
        block_int = int.from_bytes(block_bytes, byteorder="big")
        
        blocks.append(block_int)
    
    return blocks


def decode_ints_to_text(blocks: List[int], n: int) -> str:
    """
    Converte uma lista de inteiros de volta para texto.
    
    O processo inverso de encode_text_to_ints:
    1. Calcula o tamanho máximo do bloco (mesmo que na codificação)
    2. Converte cada inteiro para bytes
    3. Concatena todos os bytes
    4. Remove bytes nulos de padding do final
    5. Decodifica de UTF-8 para string
    
    Args:
        blocks: Lista de inteiros representando blocos de mensagem
        n: O módulo RSA (mesmo usado na codificação)
        
    Returns:
        A mensagem de texto original
        
    Raises:
        ValueError: Se os dados não formarem UTF-8 válido
        
    Examples:
        >>> n = 2**64
        >>> original = "Olá, RSA!"
        >>> blocks = encode_text_to_ints(original, n)
        >>> decode_ints_to_text(blocks, n) == original
        True
    """
    if not blocks:
        return ""
    
    # Calcula o tamanho máximo do bloco (deve ser consistente com encode)
    max_block_bits = n.bit_length() - 1
    max_block_bytes = max_block_bits // 8
    
    # Converte cada bloco de volta para bytes
    all_bytes = bytearray()
    
    for i, block_int in enumerate(blocks):
        # Converte inteiro para bytes
        # Usamos max_block_bytes para manter tamanho consistente (com padding de zeros)
        # exceto para o último bloco que pode ser menor
        
        if i < len(blocks) - 1:
            # Blocos intermediários: usa tamanho completo
            block_bytes = block_int.to_bytes(max_block_bytes, byteorder="big")
        else:
            # Último bloco: calcula tamanho exato necessário
            # para evitar zeros extras no final
            if block_int == 0:
                # Caso especial: bloco zerado (pode acontecer com strings curtas)
                block_bytes = b'\x00'
            else:
                # Calcula bytes necessários para representar o número
                byte_length = (block_int.bit_length() + 7) // 8
                block_bytes = block_int.to_bytes(byte_length, byteorder="big")
        
        all_bytes.extend(block_bytes)
    
    # Remove bytes nulos do final (padding)
    # Cuidado: não remover \x00 legítimos de UTF-8 (embora raros em texto normal)
    # UTF-8 não usa byte nulo exceto para o caractere NUL
    while all_bytes and all_bytes[-1] == 0:
        all_bytes.pop()
    
    # Decodifica de UTF-8
    try:
        return all_bytes.decode("utf-8")
    except UnicodeDecodeError as e:
        raise ValueError(f"Falha ao decodificar UTF-8: {e}") from e


def cipher_blocks_to_hex(blocks: List[int]) -> str:
    """
    Converte uma lista de blocos criptografados para representação hexadecimal.
    
    Cada bloco é convertido para hex e os blocos são separados por espaços.
    Isso produz uma representação legível e fácil de copiar/colar.
    
    Args:
        blocks: Lista de inteiros (blocos criptografados)
        
    Returns:
        String com blocos em hexadecimal separados por espaço
        
    Examples:
        >>> cipher_blocks_to_hex([255, 4096, 65535])
        'ff 1000 ffff'
        >>> cipher_blocks_to_hex([])
        ''
    """
    if not blocks:
        return ""
    
    # Converte cada bloco para hex (sem prefixo '0x')
    hex_blocks = [format(block, "x") for block in blocks]
    
    return " ".join(hex_blocks)


def hex_to_cipher_blocks(ciphertext: str) -> List[int]:
    """
    Converte uma string hexadecimal de volta para lista de blocos inteiros.
    
    O inverso de cipher_blocks_to_hex.
    
    Args:
        ciphertext: String com blocos hex separados por espaço
        
    Returns:
        Lista de inteiros
        
    Raises:
        ValueError: Se o formato hexadecimal for inválido
        
    Examples:
        >>> hex_to_cipher_blocks('ff 1000 ffff')
        [255, 4096, 65535]
        >>> hex_to_cipher_blocks('')
        []
    """
    ciphertext = ciphertext.strip()
    
    if not ciphertext:
        return []
    
    # Divide pelos espaços e converte cada parte
    hex_parts = ciphertext.split()
    
    try:
        blocks = [int(part, 16) for part in hex_parts]
    except ValueError as e:
        raise ValueError(f"Formato hexadecimal inválido: {e}") from e
    
    return blocks

