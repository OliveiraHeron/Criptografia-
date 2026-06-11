import random

# Funções matemáticas para o RSA
def mdc(a, b):
    while b != 0:
        a, b = b, a % b
    return a

def inverso_modular(e, phi):
    # Algoritmo de Euclides Estendido para achar o d
    fator_original, x0, x1 = phi, 0, 1
    if phi == 1:
        return 0
    while e > 1:
        q = e // phi
        e, phi = phi, e % phi
        x0, x1 = x1 - q * x0, x0
    if x1 < 0:
        x1 += fator_original
    return x1

def gerar_chaves():
    # Dois números primos (exemplos didáticos)
    p = 61
    q = 53
    n = p * q
    phi = (p - 1) * (q - 1)
    
    # Escolhe 'e' coprimo de phi
    e = 17
    while mdc(e, phi) != 1:
        e += 2
        
    # Calcula a chave privada 'd'
    d = inverso_modular(e, phi)
    
    # (Chave Pública [e, n], Chave Privada [d, n])
    return ((e, n), (d, n))

def cifrar_rsa(texto_limpo: str, chave_publica: tuple) -> list:
    e, n = chave_publica
    # Eleva cada caractere (convertido em número) a 'e' mod 'n'
    return [pow(ord(caractere), e, n) for caractere in texto_limpo]

def decifrar_rsa(texto_cifrado: list, chave_privada: tuple) -> str:
    d, n = chave_privada
    # Eleva cada número a 'd' mod 'n' e converte de volta para caractere
    return "".join([chr(pow(numero, d, n)) for numero in texto_cifrado])

# Teste rápido do RSA
if __name__ == "__main__":
    pub, priv = gerar_chaves()
    print(f"Chave Pública: {pub} | Chave Privada: {priv}")
    msg = "Ola Mundo"
    cifrado = cifrar_rsa(msg, pub)
    print(f"Cifrado: {cifrado}")
    print(f"Decifrado: {decifrar_rsa(cifrado, priv)}")