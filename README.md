# RSA Lab 🔐

Implementação educacional completa do algoritmo RSA em Python puro.

## ⚠️ Aviso de Segurança

**Esta implementação é APENAS para fins educacionais!**

NÃO use em produção porque:
- Não implementa padding seguro (OAEP, PKCS#1)
- É vulnerável a ataques de timing
- É vulnerável a ataques de texto cifrado escolhido
- Não foi auditada por especialistas

Para aplicações reais, use bibliotecas como `cryptography` ou `PyCryptodome`.

## 📖 O que é RSA?

RSA (Rivest-Shamir-Adleman) é um dos primeiros sistemas de criptografia de chave pública. A segurança do RSA baseia-se na dificuldade de fatorar números grandes.

### Conceitos Fundamentais

1. **Chave Pública (n, e)**: Pode ser compartilhada com todos
2. **Chave Privada (n, d)**: Deve ser mantida em segredo
3. **Módulo n = p × q**: Produto de dois primos grandes
4. **Função totiente φ(n) = (p-1)(q-1)**

### Operações

- **Encriptação**: `c = m^e mod n`
- **Decriptação**: `m = c^d mod n`

Funciona porque `e × d ≡ 1 (mod φ(n))`, garantindo que `(m^e)^d ≡ m (mod n)`.

## 🏗️ Estrutura do Projeto

```
rsa_lab/
├── rsa/
│   ├── __init__.py      # Exports do pacote
│   ├── math_utils.py    # GCD, Miller-Rabin, exponenciação modular
│   ├── keys.py          # Geração e gerenciamento de chaves
│   ├── codec.py         # Conversão texto ↔ inteiros
│   └── core.py          # Encriptação/decriptação
├── cli.py               # Interface de linha de comando
├── tests/
│   ├── test_math_utils.py
│   └── test_rsa_flow.py
└── README.md
```

## 🚀 Instalação

Não requer dependências externas! Usa apenas a biblioteca padrão do Python 3.

```bash
git clone https://github.com/MarceloAssis123/rsa-from-scratch
cd rsa-from-scratch
```

## 📝 Uso

### Via CLI

#### Gerar um par de chaves

```bash
python cli.py generate-keys --bits 1024 --output mykey.json
```

Com informações detalhadas:

```bash
python cli.py generate-keys --bits 2048 --output mykey.json --verbose
```

#### Encriptar uma mensagem

```bash
python cli.py encrypt --key mykey.json --message "Hello, RSA!"
```

Ou lendo de stdin:

```bash
echo "Hello, RSA!" | python cli.py encrypt --key mykey.json
```

#### Decriptar uma mensagem

```bash
python cli.py decrypt --key mykey.json --cipher "abc123 def456..."
```

Ou lendo de stdin:

```bash
python cli.py decrypt --key mykey.json < ciphertext.txt
```

### Via Python

```python
from rsa import generate_keypair, encrypt_text, decrypt_text

# Gera um par de chaves com 1024 bits
keypair = generate_keypair(bit_length=1024)

# Encripta uma mensagem
message = "Olá, RSA! 🔐"
ciphertext = encrypt_text(message, keypair)
print(f"Cifrado: {ciphertext}")

# Decripta a mensagem
decrypted = decrypt_text(ciphertext, keypair)
print(f"Decifrado: {decrypted}")
```

### Salvando e Carregando Chaves

```python
from rsa import generate_keypair, save_keypair_json, load_keypair_json

# Gera e salva
keypair = generate_keypair(1024)
save_keypair_json(keypair, "my_keys.json")

# Carrega depois
loaded_keypair = load_keypair_json("my_keys.json")
```

### Trabalhando com Inteiros Diretamente

```python
from rsa import generate_keypair, encrypt_int, decrypt_int

keypair = generate_keypair(512)

# Encripta um inteiro (deve ser < n)
message_int = 12345
cipher_int = encrypt_int(message_int, keypair.e, keypair.n)

# Decripta
decrypted_int = decrypt_int(cipher_int, keypair.d, keypair.n)
assert decrypted_int == message_int
```

## 🧪 Testes

Execute os testes com:

```bash
# Usando unittest
python -m unittest discover tests

# Ou com pytest (se instalado)
pytest tests/
```

## 🧨 Quebrando RSA (GNFS educativo)

> Protótipo simplificado para estudo. Funciona apenas para módulos pequenos
> (tipicamente 48–96 bits). Não é GNFS completo nem otimizado.

Rodar um benchmark gerando e tentando fatorar uma chave pequena:

```bash
python break_rsa/cli_break.py gnfs-benchmark --bits 72 --verbose
```

Parâmetros úteis:
- `--bits`: tamanho do módulo RSA a gerar (use valores pequenos; padrão 72)
- `--degree`: grau do polinômio `x^d - n` (padrão 3)
- `--factor-base`: limite superior da base de fatores (primos ≤ limite)
- `--sieve-bound`: janela de busca ao redor de `n**(1/d)` para coletar relações
- `--timeout`: tempo máximo em segundos para tentar coletar relações
- `--verbose`: mostra cada relação suave encontrada

Notas importantes:
- Apenas biblioteca padrão; voltado para fins didáticos.
- Pode falhar ou levar muito tempo para n > ~96 bits.
- O fluxo cobre seleção de polinômio simples, peneira curta, dependência mod 2
  e tentativa de extração de fatores via gcd.

## 🧨 Quebrando RSA com Sage (GNFS completo do SageMath)

> Requer SageMath instalado (`sage` no PATH) ou execução dentro do ambiente do Sage.

Rodar benchmarks em vários tamanhos (32, 64, 128, 256, 512 bits):

```bash
sage --python break_rsa/cli_break.py gnfs-sage-benchmark --bits-list 32,64,128,256 --timeout 120 --verbose --save-json resultados.json
```

Parâmetros:
- `--bits-list`: lista de tamanhos em bits (padrão: 32,64,128,256,512)
- `--timeout`: timeout por fatoração em segundos (None = sem limite, default None)
- `--sage-binary`: caminho do binário do Sage (padrão: `sage`)
- `--save-json`: caminho para salvar os resultados em JSON
- `--verbose`: mostra fatores encontrados

Notas:
- O Sage usa métodos completos (inclui GNFS) adequados para 128–512 bits em tempo razoável em hardware modesto; acima disso o tempo cresce rapidamente.
- Se o Sage não estiver instalado, o comando falhará com mensagem indicando a ausência do binário.

## 📚 Módulos

### `math_utils.py`

Funções matemáticas fundamentais:

| Função | Descrição |
|--------|-----------|
| `gcd(a, b)` | Máximo Divisor Comum (Euclides) |
| `extended_gcd(a, b)` | GCD estendido (coeficientes de Bézout) |
| `mod_inverse(a, m)` | Inverso modular de a mod m |
| `mod_exp(base, exp, mod)` | Exponenciação modular rápida |
| `is_probable_prime(n, k)` | Teste de Miller-Rabin |
| `generate_prime(bits)` | Gera um primo provável |

### `keys.py`

- `RSAKeyPair`: Dataclass com n, e, d, p, q
- `generate_keypair(bits, e)`: Gera par de chaves
- `save_keypair_json(kp, path)`: Salva em JSON
- `load_keypair_json(path)`: Carrega de JSON

### `codec.py`

- `encode_text_to_ints(msg, n)`: Texto → lista de inteiros
- `decode_ints_to_text(blocks, n)`: Lista de inteiros → texto
- `cipher_blocks_to_hex(blocks)`: Blocos → hex string
- `hex_to_cipher_blocks(hex)`: Hex string → blocos

### `core.py`

- `encrypt_int(m, e, n)`: Encripta inteiro
- `decrypt_int(c, d, n)`: Decripta inteiro
- `encrypt_text(msg, keypair)`: Encripta texto
- `decrypt_text(cipher, keypair)`: Decripta texto

## 🔬 Detalhes de Implementação

### Teste de Primalidade (Miller-Rabin)

O teste de Miller-Rabin é probabilístico com probabilidade de erro < (1/4)^k para k rodadas. Com k=20 (padrão), a chance de um falso positivo é < 10^-12.

### Exponenciação Modular

Usa o algoritmo "square-and-multiply" para calcular `base^exp mod n` em O(log exp) multiplicações, essencial para expoentes grandes do RSA.

### Codificação de Blocos

Mensagens longas são divididas em blocos que cabem em n-1 bits, convertidos para inteiros, encriptados individualmente, e representados em hexadecimal.

## 📄 Licença

Este projeto é disponibilizado para fins educacionais. Use por sua conta e risco.

---

Feito com ❤️ para aprender criptografia
