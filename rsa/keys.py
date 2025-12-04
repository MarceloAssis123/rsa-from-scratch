"""
Gerenciamento de chaves RSA.

Este módulo fornece:
- Estrutura de dados para armazenar pares de chaves RSA
- Geração de pares de chaves
- Serialização/deserialização de chaves em JSON
"""

import json
from dataclasses import dataclass, asdict
from typing import Optional

from .math_utils import gcd, mod_inverse, generate_prime


@dataclass
class RSAKeyPair:
    """
    Estrutura de dados para um par de chaves RSA.
    
    Contém tanto a chave pública (n, e) quanto a chave privada (n, d).
    
    Attributes:
        n: O módulo RSA (n = p * q)
        e: O expoente público (geralmente 65537)
        d: O expoente privado (inverso de e mod φ(n))
        p: Primeiro primo (opcional, para diagnóstico)
        q: Segundo primo (opcional, para diagnóstico)
        bit_length: Tamanho em bits de n (opcional, para referência)
    
    Note:
        A chave pública consiste em (n, e).
        A chave privada consiste em (n, d).
        p, q e bit_length são armazenados apenas para fins educacionais.
    """
    n: int
    e: int
    d: int
    p: Optional[int] = None
    q: Optional[int] = None
    bit_length: Optional[int] = None
    
    def __post_init__(self) -> None:
        """Valida os campos após inicialização."""
        if self.n <= 0:
            raise ValueError("n deve ser positivo")
        if self.e <= 0:
            raise ValueError("e deve ser positivo")
        if self.d <= 0:
            raise ValueError("d deve ser positivo")
    
    @property
    def public_key(self) -> tuple[int, int]:
        """Retorna a chave pública como tupla (n, e)."""
        return (self.n, self.e)
    
    @property
    def private_key(self) -> tuple[int, int]:
        """Retorna a chave privada como tupla (n, d)."""
        return (self.n, self.d)
    
    def summary(self) -> str:
        """
        Retorna um resumo legível do par de chaves.
        
        Útil para inspeção e debug.
        """
        lines = [
            "=" * 60,
            "RSA Key Pair Summary",
            "=" * 60,
            f"Bit length: {self.bit_length or self.n.bit_length()}",
            f"n (módulo):  {self.n.bit_length()} bits",
            f"e (público): {self.e}",
            f"d (privado): {self.d.bit_length()} bits",
        ]
        
        if self.p is not None and self.q is not None:
            lines.extend([
                f"p (primo 1): {self.p.bit_length()} bits",
                f"q (primo 2): {self.q.bit_length()} bits",
            ])
        
        lines.append("=" * 60)
        return "\n".join(lines)


def generate_keypair(bit_length: int = 1024, e: Optional[int] = 65537) -> RSAKeyPair:
    """
    Gera um novo par de chaves RSA.
    
    O algoritmo RSA de geração de chaves:
    1. Escolhe dois primos distintos p e q com aproximadamente bit_length/2 bits cada
    2. Calcula n = p * q (o módulo RSA)
    3. Calcula φ(n) = (p-1)(q-1) (função totiente de Euler)
    4. Escolhe e tal que 1 < e < φ(n) e gcd(e, φ(n)) = 1
    5. Calcula d = e^(-1) mod φ(n) (inverso modular)
    
    Propriedade fundamental do RSA:
        Para qualquer m < n: (m^e)^d ≡ m (mod n)
    
    Isso funciona porque:
        e*d ≡ 1 (mod φ(n))
        Logo e*d = 1 + k*φ(n) para algum k
        m^(e*d) = m^(1 + k*φ(n)) = m * (m^φ(n))^k ≡ m * 1^k ≡ m (mod n)
        (pelo Teorema de Euler: a^φ(n) ≡ 1 (mod n) se gcd(a,n) = 1)
    
    Args:
        bit_length: Tamanho total em bits de n (padrão: 1024)
        e: Expoente público desejado (padrão: 65537)
           Se None ou inválido, será escolhido automaticamente
    
    Returns:
        RSAKeyPair contendo n, e, d, p, q e bit_length
    
    Raises:
        ValueError: Se bit_length for muito pequeno
    
    Examples:
        >>> kp = generate_keypair(512)
        >>> kp.n.bit_length() >= 500
        True
        >>> kp.e
        65537
    """
    if bit_length < 16:
        raise ValueError(f"bit_length deve ser >= 16 para segurança mínima, mas foi {bit_length}")
    
    # Cada primo terá aproximadamente metade dos bits
    prime_bits = bit_length // 2
    
    while True:
        # Gera dois primos distintos
        p = generate_prime(prime_bits)
        q = generate_prime(prime_bits)
        
        # Garante que p != q
        while p == q:
            q = generate_prime(prime_bits)
        
        # Calcula n e verifica se tem o tamanho correto
        n = p * q
        
        # O produto pode ter um bit a menos em casos raros
        # Verificamos se está próximo o suficiente do tamanho desejado
        if n.bit_length() < bit_length - 1:
            continue  # Tenta novamente com novos primos
        
        # Calcula φ(n) = (p-1)(q-1)
        # Esta é a função totiente de Euler para n = p*q
        phi_n = (p - 1) * (q - 1)
        
        # Escolhe o expoente público e
        if e is not None and e > 1 and e < phi_n and gcd(e, phi_n) == 1:
            # Usa o e fornecido se for válido
            public_e = e
        else:
            # Caso contrário, tenta 65537 (escolha comum, primo de Fermat)
            # 65537 = 2^16 + 1 é eficiente para exponenciação (poucos 1s em binário)
            public_e = 65537
            
            if public_e >= phi_n or gcd(public_e, phi_n) != 1:
                # Se 65537 não funcionar, procura outro e
                public_e = 3
                while public_e < phi_n:
                    if gcd(public_e, phi_n) == 1:
                        break
                    public_e += 2  # Testa apenas ímpares
                
                if public_e >= phi_n:
                    # Muito raro: precisa gerar novos primos
                    continue
        
        # Calcula o expoente privado d = e^(-1) mod φ(n)
        # Isso garante que e*d ≡ 1 (mod φ(n))
        d = mod_inverse(public_e, phi_n)
        
        # Sucesso! Retorna o par de chaves
        return RSAKeyPair(
            n=n,
            e=public_e,
            d=d,
            p=p,
            q=q,
            bit_length=bit_length
        )


def save_keypair_json(keypair: RSAKeyPair, path: str) -> None:
    """
    Salva um par de chaves RSA em um arquivo JSON.
    
    O formato JSON armazena todos os componentes como strings numéricas
    para preservar a precisão de inteiros grandes.
    
    Args:
        keypair: O par de chaves a ser salvo
        path: Caminho do arquivo de saída
        
    Examples:
        >>> kp = generate_keypair(256)
        >>> save_keypair_json(kp, "my_key.json")
    """
    # Converte para dicionário
    data = asdict(keypair)
    
    # Converte inteiros grandes para strings (JSON não suporta int arbitrário)
    # mas mantemos como int pois json.dumps lida bem com isso
    # Nota: para inteiros muito grandes, pode ser útil converter para hex
    
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def load_keypair_json(path: str) -> RSAKeyPair:
    """
    Carrega um par de chaves RSA de um arquivo JSON.
    
    Args:
        path: Caminho do arquivo JSON
        
    Returns:
        RSAKeyPair carregado do arquivo
        
    Raises:
        FileNotFoundError: Se o arquivo não existir
        ValueError: Se o formato for inválido
        
    Examples:
        >>> kp = load_keypair_json("my_key.json")
        >>> isinstance(kp, RSAKeyPair)
        True
    """
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    
    # Valida campos obrigatórios
    required_fields = ["n", "e", "d"]
    for field in required_fields:
        if field not in data:
            raise ValueError(f"Campo obrigatório ausente no JSON: {field}")
    
    # Converte valores para inteiros (podem vir como strings de JSON antigo)
    n = int(data["n"])
    e = int(data["e"])
    d = int(data["d"])
    
    # Campos opcionais
    p = int(data["p"]) if data.get("p") is not None else None
    q = int(data["q"]) if data.get("q") is not None else None
    bit_length = int(data["bit_length"]) if data.get("bit_length") is not None else None
    
    return RSAKeyPair(n=n, e=e, d=d, p=p, q=q, bit_length=bit_length)

