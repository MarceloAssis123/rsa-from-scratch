"""
Testes para o módulo math_utils.

Testa as funções matemáticas fundamentais do RSA:
- GCD (Máximo Divisor Comum)
- GCD Estendido
- Inverso Modular
- Exponenciação Modular
- Teste de Primalidade (Miller-Rabin)
- Geração de Primos
"""

import unittest
from rsa.math_utils import (
    gcd,
    extended_gcd,
    mod_inverse,
    mod_exp,
    is_probable_prime,
    generate_prime,
)


class TestGCD(unittest.TestCase):
    """Testes para a função gcd."""
    
    def test_gcd_basic(self):
        """Testa casos básicos de GCD."""
        self.assertEqual(gcd(48, 18), 6)
        self.assertEqual(gcd(18, 48), 6)
        self.assertEqual(gcd(17, 13), 1)  # Coprimos
        self.assertEqual(gcd(100, 25), 25)
        
    def test_gcd_with_zero(self):
        """Testa GCD com zero."""
        self.assertEqual(gcd(0, 5), 5)
        self.assertEqual(gcd(5, 0), 5)
        self.assertEqual(gcd(0, 0), 0)
        
    def test_gcd_same_number(self):
        """Testa GCD de um número consigo mesmo."""
        self.assertEqual(gcd(7, 7), 7)
        self.assertEqual(gcd(100, 100), 100)
        
    def test_gcd_one(self):
        """Testa GCD com 1."""
        self.assertEqual(gcd(1, 100), 1)
        self.assertEqual(gcd(100, 1), 1)
        
    def test_gcd_negative(self):
        """Testa GCD com números negativos."""
        self.assertEqual(gcd(-48, 18), 6)
        self.assertEqual(gcd(48, -18), 6)
        self.assertEqual(gcd(-48, -18), 6)
        
    def test_gcd_large_numbers(self):
        """Testa GCD com números grandes."""
        a = 123456789012345678901234567890
        b = 987654321098765432109876543210
        result = gcd(a, b)
        self.assertEqual(a % result, 0)
        self.assertEqual(b % result, 0)


class TestExtendedGCD(unittest.TestCase):
    """Testes para a função extended_gcd."""
    
    def test_bezout_identity(self):
        """Verifica a identidade de Bézout: a*x + b*y = gcd(a,b)."""
        test_cases = [
            (35, 15),
            (48, 18),
            (17, 13),
            (100, 25),
            (1, 1),
            (7, 0),
        ]
        
        for a, b in test_cases:
            with self.subTest(a=a, b=b):
                g, x, y = extended_gcd(a, b)
                self.assertEqual(a * x + b * y, g)
                self.assertEqual(g, gcd(a, b))
                
    def test_extended_gcd_coprime(self):
        """Testa GCD estendido com números coprimos."""
        g, x, y = extended_gcd(17, 13)
        self.assertEqual(g, 1)
        self.assertEqual(17 * x + 13 * y, 1)
        
    def test_extended_gcd_large(self):
        """Testa GCD estendido com números grandes."""
        a = 123456789
        b = 987654321
        g, x, y = extended_gcd(a, b)
        self.assertEqual(a * x + b * y, g)


class TestModInverse(unittest.TestCase):
    """Testes para a função mod_inverse."""
    
    def test_mod_inverse_basic(self):
        """Testa casos básicos de inverso modular."""
        # 3 * 4 = 12 ≡ 1 (mod 11)
        self.assertEqual(mod_inverse(3, 11), 4)
        
        # 7 * 15 = 105 ≡ 1 (mod 26)
        self.assertEqual(mod_inverse(7, 26), 15)
        
    def test_mod_inverse_verification(self):
        """Verifica que a * inverse ≡ 1 (mod m)."""
        test_cases = [
            (3, 11),
            (7, 26),
            (17, 100),
            (65537, 3120),  # Comum no RSA
        ]
        
        for a, m in test_cases:
            with self.subTest(a=a, m=m):
                inv = mod_inverse(a, m)
                self.assertEqual((a * inv) % m, 1)
                
    def test_mod_inverse_no_inverse(self):
        """Testa quando o inverso não existe."""
        with self.assertRaises(ValueError):
            mod_inverse(2, 4)  # gcd(2, 4) = 2 != 1
            
        with self.assertRaises(ValueError):
            mod_inverse(6, 9)  # gcd(6, 9) = 3 != 1
            
    def test_mod_inverse_result_range(self):
        """Verifica que o resultado está no intervalo correto."""
        inv = mod_inverse(3, 11)
        self.assertTrue(0 <= inv < 11)


class TestModExp(unittest.TestCase):
    """Testes para a função mod_exp."""
    
    def test_mod_exp_basic(self):
        """Testa casos básicos de exponenciação modular."""
        # 2^10 = 1024 ≡ 24 (mod 1000)
        self.assertEqual(mod_exp(2, 10, 1000), 24)
        
        # 3^7 = 2187 ≡ 9 (mod 11)
        self.assertEqual(mod_exp(3, 7, 11), 9)
        
    def test_mod_exp_vs_builtin(self):
        """Compara com a função builtin pow."""
        import random
        
        for _ in range(100):
            base = random.randint(1, 1000)
            exp = random.randint(1, 1000)
            mod = random.randint(2, 1000)
            
            self.assertEqual(
                mod_exp(base, exp, mod),
                pow(base, exp, mod),
                f"Falhou para base={base}, exp={exp}, mod={mod}"
            )
            
    def test_mod_exp_edge_cases(self):
        """Testa casos de borda."""
        # Expoente 0
        self.assertEqual(mod_exp(5, 0, 7), 1)
        
        # Expoente 1
        self.assertEqual(mod_exp(5, 1, 7), 5)
        
        # Base 0
        self.assertEqual(mod_exp(0, 5, 7), 0)
        
        # Módulo 1 (qualquer coisa mod 1 é 0)
        self.assertEqual(mod_exp(5, 10, 1), 0)
        
    def test_mod_exp_large_numbers(self):
        """Testa com números grandes (importante para RSA)."""
        # Números típicos de RSA
        base = 12345678901234567890
        exp = 65537
        mod = 98765432109876543210
        
        result = mod_exp(base, exp, mod)
        expected = pow(base, exp, mod)
        
        self.assertEqual(result, expected)


class TestIsProbablePrime(unittest.TestCase):
    """Testes para a função is_probable_prime."""
    
    # Alguns primos conhecidos
    KNOWN_PRIMES = [
        2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47,
        53, 59, 61, 67, 71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113,
        104729,  # Primo maior
        15485863,  # 1 milhãoésimo primo
    ]
    
    # Alguns compostos conhecidos
    KNOWN_COMPOSITES = [
        4, 6, 8, 9, 10, 12, 14, 15, 16, 18, 20,
        21, 22, 24, 25, 26, 27, 28, 30,
        561,  # Número de Carmichael
        1105,  # Outro número de Carmichael
    ]
    
    def test_known_primes(self):
        """Testa que primos conhecidos são identificados como primos."""
        for p in self.KNOWN_PRIMES:
            with self.subTest(p=p):
                self.assertTrue(
                    is_probable_prime(p),
                    f"{p} deveria ser identificado como primo"
                )
                
    def test_known_composites(self):
        """Testa que compostos conhecidos são identificados como compostos."""
        for c in self.KNOWN_COMPOSITES:
            with self.subTest(c=c):
                self.assertFalse(
                    is_probable_prime(c),
                    f"{c} deveria ser identificado como composto"
                )
                
    def test_small_numbers(self):
        """Testa números pequenos."""
        self.assertFalse(is_probable_prime(0))
        self.assertFalse(is_probable_prime(1))
        self.assertTrue(is_probable_prime(2))
        self.assertTrue(is_probable_prime(3))
        
    def test_even_numbers(self):
        """Testa que números pares > 2 são compostos."""
        for n in range(4, 100, 2):
            self.assertFalse(is_probable_prime(n))


class TestGeneratePrime(unittest.TestCase):
    """Testes para a função generate_prime."""
    
    def test_generate_prime_bit_length(self):
        """Verifica que o primo gerado tem o tamanho correto de bits."""
        for bits in [8, 16, 32, 64]:
            with self.subTest(bits=bits):
                p = generate_prime(bits)
                self.assertEqual(
                    p.bit_length(), bits,
                    f"Primo deveria ter {bits} bits, mas tem {p.bit_length()}"
                )
                
    def test_generate_prime_is_prime(self):
        """Verifica que o número gerado passa no teste de primalidade."""
        for bits in [16, 32, 64]:
            with self.subTest(bits=bits):
                p = generate_prime(bits)
                self.assertTrue(
                    is_probable_prime(p),
                    f"Número gerado {p} deveria ser primo"
                )
                
    def test_generate_prime_is_odd(self):
        """Verifica que o primo gerado é ímpar."""
        for _ in range(10):
            p = generate_prime(32)
            self.assertEqual(p % 2, 1, f"Primo {p} deveria ser ímpar")
            
    def test_generate_prime_small_divisibility(self):
        """Verifica que primos gerados não são divisíveis por pequenos primos."""
        small_primes = [3, 5, 7, 11, 13]
        
        for _ in range(5):
            p = generate_prime(64)
            for sp in small_primes:
                if p != sp:
                    self.assertNotEqual(
                        p % sp, 0,
                        f"Primo {p} não deveria ser divisível por {sp}"
                    )
                    
    def test_generate_prime_invalid_bits(self):
        """Testa que bit_length inválido levanta erro."""
        with self.assertRaises(ValueError):
            generate_prime(1)
        with self.assertRaises(ValueError):
            generate_prime(0)
        with self.assertRaises(ValueError):
            generate_prime(-5)


if __name__ == "__main__":
    unittest.main()

