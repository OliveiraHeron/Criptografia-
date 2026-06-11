from sha256 import sha_256
from rsa_custom import gerar_chaves

def assinar_documento(caminho_arquivo: str, chave_privada: tuple) -> list:
    with open(caminho_arquivo, 'rb') as f:
        conteudo = f.read()

    hash_bytes = sha_256(conteudo)
    hash_hex = hash_bytes.hex()

    d, n = chave_privada
    assinatura = [pow(ord(c), d, n) for c in hash_hex]

    return assinatura

def verificar_autenticidade(caminho_arquivo: str, assinatura: list, chave_publica: tuple) -> bool:
    with open(caminho_arquivo, 'rb') as f:
        conteudo = f.read()

    hash_atual = sha_256(conteudo).hex()

    e, n = chave_publica
    hash_descriptografado = "".join(chr(pow(num, e, n)) for num in assinatura)

    return hash_atual == hash_descriptografado

if __name__ == "__main__":
    with open("contrato.txt", "w") as f:
        f.write("Heron.")

    pub, priv = gerar_chaves()

    assinatura = assinar_documento("contrato.txt", priv)
    print(f"Assinatura Gerada (Lista de inteiros RSA): {assinatura[:5]}...")

    valido = verificar_autenticidade("contrato.txt", assinatura, pub)
    print(f"Documento é autêntico? {valido}")

    with open("contrato.txt", "w") as f:
        f.write("Eu, fulano, NAO aceito os termos deste contrato.")

    valido_apos_fraude = verificar_autenticidade("contrato.txt", assinatura, pub)
    print(f"Documento após alteração é autêntico? {valido_apos_fraude} (Esperado: False)")