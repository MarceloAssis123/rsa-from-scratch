"""
Utilitários matemáticos para RSA.

Este módulo implementa as funções matemáticas fundamentais necessárias
para o algoritmo RSA:
- GCD (Máximo Divisor Comum) via Algoritmo de Euclides
- GCD Estendido para encontrar coeficientes de Bézout
- Inverso Modular
- Exponenciação Modular (square-and-multiply)
- Teste de Primalidade de Miller-Rabin
- Geração de Números Primos
"""

import secrets
from typing import Tuple


def gcd(a: int, b: int) -> int:
    """
    Calcula o Máximo Divisor Comum (GCD) de dois inteiros usando o Algoritmo de Euclides.
    
    O algoritmo funciona pela propriedade: gcd(a, b) = gcd(b, a mod b)
    Repetimos até que b seja 0, então gcd(a, 0) = |a|.
    
    Args:
        a: Primeiro inteiro
        b: Segundo inteiro
        
    Returns:
        O maior inteiro que divide ambos a e b (sempre não-negativo)
        
    Examples:
        >>> gcd(48, 18)
        6
        >>> gcd(17, 13)
        1
        >>> gcd(0, 5)
        5
    """
    # Trabalhar com valores absolutos para lidar com negativos
    a, b = abs(a), abs(b)
    
    # Algoritmo de Euclides iterativo
    while b != 0:
        a, b = b, a % b
    
    return a


def extended_gcd(a: int, b: int) -> Tuple[int, int, int]:
    """
    Algoritmo de Euclides Estendido.
    
    Encontra g, x, y tais que: a*x + b*y = g = gcd(a, b)
    
    Isso é fundamental para calcular o inverso modular.
    
    A ideia é rastrear os coeficientes durante o algoritmo de Euclides:
    - Começamos com (a, 1, 0) e (b, 0, 1) representando a = 1*a + 0*b e b = 0*a + 1*b
    - A cada passo, atualizamos os coeficientes junto com o resto
    
    Args:
        a: Primeiro inteiro
        b: Segundo inteiro
        
    Returns:
        Tupla (g, x, y) onde:
        - g = gcd(a, b)
        - x, y são coeficientes tais que a*x + b*y = g
        
    Examples:
        >>> g, x, y = extended_gcd(35, 15)
        >>> g
        5
        >>> 35*x + 15*y == g
        True
    """
    # Caso base: gcd(a, 0) = a, e a = 1*a + 0*0
    if b == 0:
        return (abs(a), 1 if a >= 0 else -1, 0)
    
    # Mantemos os valores antigos de x e y
    old_x, x = 1, 0
    old_y, y = 0, 1
    
    # Precisamos do sinal original de a e b para os coeficientes
    original_a, original_b = a, b
    a, b = abs(a), abs(b)
    
    while b != 0:
        quotient = a // b
        
        # Atualiza a e b (Euclides padrão)
        a, b = b, a % b
        
        # Atualiza os coeficientes
        # Se a = q*b + r, então r = a - q*b
        # Os novos coeficientes são: x_new = x_old - q*x, y_new = y_old - q*y
        old_x, x = x, old_x - quotient * x
        old_y, y = y, old_y - quotient * y
    
    # Ajusta sinais se os valores originais eram negativos
    if original_a < 0:
        old_x = -old_x
    if original_b < 0:
        old_y = -old_y
    
    return (a, old_x, old_y)


def mod_inverse(a: int, m: int) -> int:
    """
    Calcula o inverso modular de 'a' módulo 'm'.
    
    O inverso modular de 'a' mod 'm' é um inteiro 'x' tal que:
        (a * x) ≡ 1 (mod m)
    
    O inverso só existe se gcd(a, m) = 1 (a e m são coprimos).
    
    Usamos o algoritmo de Euclides estendido:
    - Se a*x + m*y = 1, então a*x ≡ 1 (mod m)
    - Logo x é o inverso modular de a
    
    Args:
        a: O inteiro para o qual queremos o inverso
        m: O módulo
        
    Returns:
        O inverso modular de a mod m (sempre no intervalo [0, m-1])
        
    Raises:
        ValueError: Se o inverso modular não existe (gcd(a, m) != 1)
        
    Examples:
        >>> mod_inverse(3, 11)  # 3 * 4 = 12 ≡ 1 (mod 11)
        4
        >>> mod_inverse(7, 26)  # 7 * 15 = 105 ≡ 1 (mod 26)
        15
    """
    if m <= 0:
        raise ValueError(f"O módulo deve ser positivo, mas foi {m}")
    
    g, x, _ = extended_gcd(a, m)
    
    if g != 1:
        raise ValueError(
            f"O inverso modular não existe: gcd({a}, {m}) = {g} != 1"
        )
    
    # Garante que o resultado está no intervalo [0, m-1]
    return x % m


def mod_exp(base: int, exponent: int, modulus: int) -> int:
    """
    Calcula (base^exponent) mod modulus usando exponenciação modular rápida.
    
    Implementa o algoritmo "square-and-multiply" (também conhecido como
    "binary exponentiation" ou "exponenciação por quadrados"):
    
    A ideia é decompor o expoente em binário e usar a propriedade:
        base^(2k) = (base^k)^2
        base^(2k+1) = base * (base^k)^2
    
    Por exemplo, para calcular base^13:
        13 em binário = 1101
        base^13 = base^8 * base^4 * base^1
    
    Complexidade: O(log(exponent)) multiplicações modulares
    
    Args:
        base: A base da exponenciação
        exponent: O expoente (deve ser não-negativo)
        modulus: O módulo (deve ser positivo)
        
    Returns:
        (base^exponent) mod modulus
        
    Raises:
        ValueError: Se exponent < 0 ou modulus <= 0
        
    Examples:
        >>> mod_exp(2, 10, 1000)  # 2^10 = 1024 ≡ 24 (mod 1000)
        24
        >>> mod_exp(3, 7, 11)  # 3^7 = 2187 ≡ 9 (mod 11)
        9
    """
    if modulus <= 0:
        raise ValueError(f"O módulo deve ser positivo, mas foi {modulus}")
    
    if exponent < 0:
        raise ValueError(f"O expoente deve ser não-negativo, mas foi {exponent}")
    
    # Caso especial: qualquer coisa mod 1 é 0
    if modulus == 1:
        return 0
    
    # Normaliza a base
    base = base % modulus
    result = 1
    
    # Square-and-multiply: processa cada bit do expoente
    # Começando do bit menos significativo
    while exponent > 0:
        # Se o bit atual é 1, multiplica o resultado pela base atual
        if exponent & 1:  # equivalente a: exponent % 2 == 1
            result = (result * base) % modulus
        
        # Eleva a base ao quadrado para o próximo bit
        base = (base * base) % modulus
        
        # Move para o próximo bit (divide expoente por 2)
        exponent >>= 1  # equivalente a: exponent //= 2
    
    return result


def is_probable_prime(n: int, k: int = 20) -> bool:
    """
    Teste de primalidade probabilístico de Miller-Rabin.
    
    O teste de Miller-Rabin é baseado no Pequeno Teorema de Fermat e em
    propriedades de raízes quadradas de 1 módulo um primo.
    
    TEORIA:
    Para um primo ímpar p, podemos escrever p-1 = 2^r * d, onde d é ímpar.
    
    Pelo Pequeno Teorema de Fermat, se p é primo e gcd(a, p) = 1:
        a^(p-1) ≡ 1 (mod p)
    
    Além disso, as únicas raízes quadradas de 1 mod p são 1 e -1 (ou p-1).
    
    Para um número composto, existe uma alta probabilidade de que um
    "testemunho" aleatório 'a' revele que n não é primo.
    
    ALGORITMO:
    1. Escreva n-1 = 2^r * d (d ímpar)
    2. Para cada testemunho a:
       - Calcule x = a^d mod n
       - Se x == 1 ou x == n-1, passe para o próximo testemunho
       - Senão, eleve x ao quadrado r-1 vezes:
         - Se algum x == n-1, passe para o próximo testemunho
         - Se x == 1 (antes de n-1), n é composto
       - Se nunca encontrou n-1, n é composto
    3. Se passou todos os testes, n é provavelmente primo
    
    Probabilidade de erro: < (1/4)^k para k rodadas
    Com k=20, chance de erro < 10^-12
    
    Args:
        n: O número a ser testado
        k: Número de rodadas (testemunhos a verificar)
        
    Returns:
        True se n é provavelmente primo, False se definitivamente composto
        
    Examples:
        >>> is_probable_prime(17)
        True
        >>> is_probable_prime(15)
        False
        >>> is_probable_prime(104729)  # Primo
        True
    """
    # Casos triviais
    if n < 2:
        return False
    if n == 2:
        return True
    if n == 3:
        return True
    if n % 2 == 0:
        return False
    
    # Pequenos primos para teste rápido
    small_primes = [3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]
    for p in small_primes:
        if n == p:
            return True
        if n % p == 0:
            return False
    
    # Escreve n-1 como 2^r * d, onde d é ímpar
    # Exemplo: se n=13, então n-1=12=4*3=2^2*3, logo r=2, d=3
    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2
    # Agora temos: n - 1 = 2^r * d
    
    # Função interna para verificar um testemunho
    def check_witness(a: int) -> bool:
        """
        Verifica se 'a' é um testemunho de que n é composto.
        Retorna True se n passa o teste (provavelmente primo).
        Retorna False se n falha o teste (definitivamente composto).
        """
        # x = a^d mod n
        x = mod_exp(a, d, n)
        
        # Se a^d ≡ 1 (mod n), passa o teste
        if x == 1 or x == n - 1:
            return True
        
        # Eleva x ao quadrado r-1 vezes
        for _ in range(r - 1):
            x = mod_exp(x, 2, n)
            
            # Se encontramos -1 (n-1), passa o teste
            if x == n - 1:
                return True
            
            # Se encontramos 1 antes de -1, n é composto
            # (raiz quadrada não-trivial de 1)
            if x == 1:
                return False
        
        # Se nunca encontramos n-1, n é composto
        return False
    
    # Executa k rodadas com testemunhos aleatórios
    for _ in range(k):
        # Escolhe um testemunho aleatório no intervalo [2, n-2]
        a = secrets.randbelow(n - 3) + 2
        
        if not check_witness(a):
            return False  # Definitivamente composto
    
    # Passou em todas as rodadas: provavelmente primo
    return True


def generate_prime(bit_length: int) -> int:
    """
    Gera um número primo provável com o número especificado de bits.
    
    O processo:
    1. Gera um número aleatório com bit_length bits
    2. Garante que o bit mais significativo está setado (para ter exatamente bit_length bits)
    3. Garante que o número é ímpar (primos > 2 são ímpares)
    4. Testa primalidade com Miller-Rabin
    5. Se não for primo, incrementa por 2 e repete o teste
    
    Args:
        bit_length: O número de bits do primo a ser gerado (deve ser >= 2)
        
    Returns:
        Um número primo provável com exatamente bit_length bits
        
    Raises:
        ValueError: Se bit_length < 2
        
    Examples:
        >>> p = generate_prime(16)
        >>> p.bit_length() == 16
        True
        >>> is_probable_prime(p)
        True
    """
    if bit_length < 2:
        raise ValueError(f"bit_length deve ser >= 2, mas foi {bit_length}")
    
    while True:
        # Gera um número aleatório com bit_length bits
        candidate = secrets.randbits(bit_length)
        
        # Seta o bit mais significativo para garantir exatamente bit_length bits
        # Por exemplo, para 8 bits: seta o bit 7 (valor 128)
        candidate |= (1 << (bit_length - 1))
        
        # Seta o bit menos significativo para garantir que é ímpar
        candidate |= 1
        
        # Testa primalidade
        if is_probable_prime(candidate):
            return candidate
        
        # Se não for primo, tenta o próximo ímpar
        # Em média, precisamos testar O(bit_length) candidatos
        candidate += 2
        
        # Verifica se ainda tem o tamanho correto de bits
        # Se não, gera um novo candidato
        if candidate.bit_length() > bit_length:
            continue
        
        if is_probable_prime(candidate):
            return candidate

