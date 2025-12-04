"""
Testes para o fluxo completo do RSA.

Testa:
- Geração de chaves
- Encriptação/decriptação de inteiros
- Encriptação/decriptação de texto
- Codificação/decodificação de blocos
"""

import unittest
import tempfile
import os

from rsa import (
    # Keys
    RSAKeyPair,
    generate_keypair,
    save_keypair_json,
    load_keypair_json,
    # Core
    encrypt_int,
    decrypt_int,
    encrypt_text,
    decrypt_text,
    # Codec
    encode_text_to_ints,
    decode_ints_to_text,
    cipher_blocks_to_hex,
    hex_to_cipher_blocks,
    # Math utils para verificação
    is_probable_prime,
)


class TestKeyGeneration(unittest.TestCase):
    """Testes para geração de chaves RSA."""
    
    def test_generate_keypair_basic(self):
        """Testa geração básica de chaves."""
        kp = generate_keypair(256)
        
        self.assertIsInstance(kp, RSAKeyPair)
        self.assertIsNotNone(kp.n)
        self.assertIsNotNone(kp.e)
        self.assertIsNotNone(kp.d)
        
    def test_keypair_components(self):
        """Verifica que os componentes da chave são válidos."""
        kp = generate_keypair(256)
        
        # n deve ser produto de dois primos
        self.assertIsNotNone(kp.p)
        self.assertIsNotNone(kp.q)
        self.assertEqual(kp.n, kp.p * kp.q)
        
        # p e q devem ser primos
        self.assertTrue(is_probable_prime(kp.p))
        self.assertTrue(is_probable_prime(kp.q))
        
        # p e q devem ser diferentes
        self.assertNotEqual(kp.p, kp.q)
        
    def test_keypair_bit_length(self):
        """Verifica que n tem aproximadamente o tamanho correto."""
        for bits in [256, 512]:
            with self.subTest(bits=bits):
                kp = generate_keypair(bits)
                # n deve ter entre bits-1 e bits bits
                self.assertGreaterEqual(kp.n.bit_length(), bits - 1)
                self.assertLessEqual(kp.n.bit_length(), bits + 1)
                
    def test_public_private_key_properties(self):
        """Testa as propriedades public_key e private_key."""
        kp = generate_keypair(256)
        
        n, e = kp.public_key
        n2, d = kp.private_key
        
        self.assertEqual(n, n2)
        self.assertEqual(n, kp.n)
        self.assertEqual(e, kp.e)
        self.assertEqual(d, kp.d)


class TestKeySerialization(unittest.TestCase):
    """Testes para serialização de chaves."""
    
    def test_save_load_keypair(self):
        """Testa salvar e carregar um par de chaves."""
        kp = generate_keypair(256)
        
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", delete=False
        ) as f:
            temp_path = f.name
            
        try:
            save_keypair_json(kp, temp_path)
            loaded = load_keypair_json(temp_path)
            
            self.assertEqual(loaded.n, kp.n)
            self.assertEqual(loaded.e, kp.e)
            self.assertEqual(loaded.d, kp.d)
            self.assertEqual(loaded.p, kp.p)
            self.assertEqual(loaded.q, kp.q)
        finally:
            os.unlink(temp_path)
            
    def test_load_nonexistent_file(self):
        """Testa carregar arquivo que não existe."""
        with self.assertRaises(FileNotFoundError):
            load_keypair_json("/path/that/does/not/exist.json")


class TestIntEncryption(unittest.TestCase):
    """Testes para encriptação/decriptação de inteiros."""
    
    @classmethod
    def setUpClass(cls):
        """Gera um par de chaves para usar nos testes."""
        cls.keypair = generate_keypair(256)
        
    def test_encrypt_decrypt_int(self):
        """Testa que decrypt(encrypt(m)) == m."""
        test_values = [0, 1, 42, 255, 65535, 123456789]
        
        for m in test_values:
            if m < self.keypair.n:
                with self.subTest(m=m):
                    c = encrypt_int(m, self.keypair.e, self.keypair.n)
                    decrypted = decrypt_int(c, self.keypair.d, self.keypair.n)
                    self.assertEqual(decrypted, m)
                    
    def test_encrypt_changes_value(self):
        """Verifica que a encriptação altera o valor (exceto para casos triviais)."""
        m = 12345
        c = encrypt_int(m, self.keypair.e, self.keypair.n)
        
        # m != c (na maioria dos casos)
        # Nota: teoricamente pode ser igual em casos raros, mas muito improvável
        self.assertNotEqual(m, c)
        
    def test_encrypt_int_bounds(self):
        """Testa validação de limites."""
        n = self.keypair.n
        e = self.keypair.e
        
        # m < 0 deve falhar
        with self.assertRaises(ValueError):
            encrypt_int(-1, e, n)
            
        # m >= n deve falhar
        with self.assertRaises(ValueError):
            encrypt_int(n, e, n)
            
        with self.assertRaises(ValueError):
            encrypt_int(n + 1, e, n)
            
    def test_encrypt_int_random(self):
        """Testa com valores aleatórios."""
        import random
        
        for _ in range(20):
            m = random.randint(0, self.keypair.n - 1)
            c = encrypt_int(m, self.keypair.e, self.keypair.n)
            decrypted = decrypt_int(c, self.keypair.d, self.keypair.n)
            self.assertEqual(decrypted, m)


class TestCodec(unittest.TestCase):
    """Testes para codificação/decodificação."""
    
    @classmethod
    def setUpClass(cls):
        """Gera um par de chaves para usar nos testes."""
        cls.keypair = generate_keypair(512)
        cls.n = cls.keypair.n
        
    def test_encode_decode_simple(self):
        """Testa codificação/decodificação simples."""
        message = "Hello"
        blocks = encode_text_to_ints(message, self.n)
        decoded = decode_ints_to_text(blocks, self.n)
        self.assertEqual(decoded, message)
        
    def test_encode_decode_unicode(self):
        """Testa com caracteres Unicode."""
        message = "Olá, RSA! 🔐"
        blocks = encode_text_to_ints(message, self.n)
        decoded = decode_ints_to_text(blocks, self.n)
        self.assertEqual(decoded, message)
        
    def test_encode_decode_long_message(self):
        """Testa com mensagem longa (múltiplos blocos)."""
        message = "A" * 500  # Mensagem longa para forçar múltiplos blocos
        blocks = encode_text_to_ints(message, self.n)
        
        # Deve ter mais de um bloco
        self.assertGreater(len(blocks), 1)
        
        decoded = decode_ints_to_text(blocks, self.n)
        self.assertEqual(decoded, message)
        
    def test_encode_empty_string(self):
        """Testa com string vazia."""
        blocks = encode_text_to_ints("", self.n)
        self.assertEqual(blocks, [])
        
    def test_hex_conversion(self):
        """Testa conversão para/de hexadecimal."""
        blocks = [255, 4096, 65535, 123456789]
        
        hex_str = cipher_blocks_to_hex(blocks)
        recovered = hex_to_cipher_blocks(hex_str)
        
        self.assertEqual(recovered, blocks)
        
    def test_hex_empty(self):
        """Testa conversão hex com lista vazia."""
        self.assertEqual(cipher_blocks_to_hex([]), "")
        self.assertEqual(hex_to_cipher_blocks(""), [])


class TestTextEncryption(unittest.TestCase):
    """Testes para encriptação/decriptação de texto completo."""
    
    @classmethod
    def setUpClass(cls):
        """Gera um par de chaves para usar nos testes."""
        cls.keypair = generate_keypair(512)
        
    def test_encrypt_decrypt_simple(self):
        """Testa encriptação/decriptação de texto simples."""
        message = "hello"
        ciphertext = encrypt_text(message, self.keypair)
        decrypted = decrypt_text(ciphertext, self.keypair)
        self.assertEqual(decrypted, message)
        
    def test_encrypt_decrypt_unicode(self):
        """Testa com caracteres Unicode e emojis."""
        messages = [
            "Olá, RSA!",
            "Привет мир",  # Russo
            "こんにちは",   # Japonês
            "🔐🔑🔒",      # Emojis
            "Café résumé naïve",  # Acentos
        ]
        
        for message in messages:
            with self.subTest(message=message):
                ciphertext = encrypt_text(message, self.keypair)
                decrypted = decrypt_text(ciphertext, self.keypair)
                self.assertEqual(decrypted, message)
                
    def test_encrypt_decrypt_long_message(self):
        """Testa com mensagem longa que requer múltiplos blocos."""
        message = "RSA " * 100  # 400 caracteres
        ciphertext = encrypt_text(message, self.keypair)
        decrypted = decrypt_text(ciphertext, self.keypair)
        self.assertEqual(decrypted, message)
        
    def test_ciphertext_format(self):
        """Verifica que o ciphertext está em formato hexadecimal."""
        message = "test"
        ciphertext = encrypt_text(message, self.keypair)
        
        # Ciphertext deve conter apenas hex e espaços
        for char in ciphertext:
            self.assertIn(
                char,
                "0123456789abcdef ",
                f"Caractere inválido no ciphertext: {char}"
            )
            
    def test_different_keys_different_ciphertext(self):
        """Verifica que chaves diferentes produzem ciphertexts diferentes."""
        message = "same message"
        
        kp1 = generate_keypair(256)
        kp2 = generate_keypair(256)
        
        c1 = encrypt_text(message, kp1)
        c2 = encrypt_text(message, kp2)
        
        # Ciphertexts devem ser diferentes (com alta probabilidade)
        self.assertNotEqual(c1, c2)
        
    def test_roundtrip_preserves_exact_content(self):
        """Verifica que o roundtrip preserva o conteúdo exato."""
        messages = [
            "Simple ASCII",
            "With\nnewlines\nand\ttabs",
            "  spaces at edges  ",
            "Special chars: !@#$%^&*()",
            "Numbers: 12345.67890",
        ]
        
        for message in messages:
            with self.subTest(message=repr(message)):
                ciphertext = encrypt_text(message, self.keypair)
                decrypted = decrypt_text(ciphertext, self.keypair)
                self.assertEqual(decrypted, message)


class TestMathematicalProperties(unittest.TestCase):
    """Testes das propriedades matemáticas do RSA."""
    
    def test_rsa_correctness(self):
        """
        Verifica a propriedade fundamental do RSA:
        Para todo m < n: (m^e)^d ≡ m (mod n)
        """
        kp = generate_keypair(256)
        
        import random
        for _ in range(10):
            m = random.randint(1, kp.n - 1)
            
            # Encripta: c = m^e mod n
            c = encrypt_int(m, kp.e, kp.n)
            
            # Decripta: m' = c^d mod n
            m_prime = decrypt_int(c, kp.d, kp.n)
            
            # Deve recuperar m original
            self.assertEqual(m_prime, m)
            
    def test_ed_relationship(self):
        """Verifica que e*d ≡ 1 (mod φ(n))."""
        kp = generate_keypair(256)
        
        # φ(n) = (p-1)(q-1)
        phi_n = (kp.p - 1) * (kp.q - 1)
        
        # e*d mod φ(n) deve ser 1
        self.assertEqual((kp.e * kp.d) % phi_n, 1)


if __name__ == "__main__":
    unittest.main()

