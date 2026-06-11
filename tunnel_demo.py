import socket
import sys
import time
import os
import struct
import rsa_custom
from crypto import cifrar_cbc, decifrar_cbc, pad, unpad

IV_TUNEL = b'iv_do_tunel_1234'

def enviar_pacote_seguro(sock: socket.socket, dados_binarios: bytes):
    tamanho = len(dados_binarios)
    sock.sendall(struct.pack('!I', tamanho) + dados_binarios)

def receber_pacote_seguro(sock: socket.socket) -> bytes:
    tamanho_bytes = sock.recv(4)
    if not tamanho_bytes or len(tamanho_bytes) < 4:
        return b''

    tamanho = struct.unpack('!I', tamanho_bytes)[0]

    dados = b''
    while len(dados) < tamanho:
        bloco = sock.recv(tamanho - len(dados))
        if not bloco:
            break
        dados += bloco

    return dados


def rodar_servidor_tunel():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(('127.0.0.1', 9999))
    server.listen(1)

    print("\n[LADO A] Aguardando conexão do Lado B para iniciar o protocolo...")
    conn, addr = server.accept()
    print("[LADO A] Conexão TCP estabelecida.")

    try:
        print("[LADO A] Gerando chaves assimétricas RSA (Primos Didáticos)...")
        pub_a, priv_a = rsa_custom.gerar_chaves()

        string_pub = f"{pub_a[0]},{pub_a[1]}"
        conn.send(string_pub.encode('utf-8'))
        print(f"[LADO A] Chave Pública enviada para B: (e={pub_a[0]}, n={pub_a[1]})")

        print("[LADO A] Aguardando o Lado B enviar a chave simétrica cifrada...")
        dados_chave_cifrada = conn.recv(4096).decode('utf-8')

        if not dados_chave_cifrada:
            raise ValueError("Lado B desconectou durante o handshake.")

        lista_inteiros_rsa = list(map(int, dados_chave_cifrada.split(",")))

        chave_aes_hex = rsa_custom.decifrar_rsa(lista_inteiros_rsa, priv_a)
        CHAVE_COMPARTILHADA_AES = bytes.fromhex(chave_aes_hex)

        print("[LADO A] Sucesso! Chave AES decifrada com a Privada RSA.")
        print(f"Chave de Sessão AES Estabelecida: {CHAVE_COMPARTILHADA_AES.hex()}")
        print("=" * 60)
        print("TÚNEL ATIVO — COMUNICAÇÃO DUPLA CRIPTOGRAFADA")
        print("=" * 60)
        print("-> Aguardando a primeira mensagem do Lado B...\n")

        while True:
            dados_brutos = receber_pacote_seguro(conn)

            if not dados_brutos:
                print("\n[LADO A] Conexão encerrada pelo Lado B.")
                break

            dados_limpos = decifrar_cbc(
                dados_brutos,
                CHAVE_COMPARTILHADA_AES,
                IV_TUNEL
            )

            msg_recebida = dados_limpos.decode('utf-8', errors='ignore')

            if msg_recebida.lower() == 'sair':
                print("\n[LADO A] O Lado B encerrou a sessão do túnel.")
                break

            print(f"\n[INTERCEPTAÇÃO] Capturado no cabo (Hex): {dados_brutos.hex()[:40]}...")
            print(f"[LADO A] Mensagem decifrada de B: '{msg_recebida}'")
            print("-" * 50)

            msg_resposta = input("[LADO A] Digite sua resposta para B (ou 'sair'): ").strip()

            if not msg_resposta:
                msg_resposta = "..."

            msg_pad = pad(msg_resposta.encode('utf-8'))
            dados_cifrados = cifrar_cbc(
                msg_pad,
                CHAVE_COMPARTILHADA_AES,
                IV_TUNEL
            )

            enviar_pacote_seguro(conn, dados_cifrados)

            if msg_resposta.lower() == 'sair':
                print("\n[LADO A] Você encerrou a sessão.")
                break

            print("\n[LADO A] Resposta enviada. Aguardando nova mensagem de B...")

    except Exception as e:
        print(f"\nErro no protocolo do Lado A: {e}")

    conn.close()
    server.close()


def rodar_cliente_tunel():
    time.sleep(0.5)
    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

    try:
        client.connect(('127.0.0.1', 9999))
        print("[LADO B] Conectado ao Lado A.")

        dados_pub_a = client.recv(1024).decode('utf-8')

        if not dados_pub_a:
            raise ValueError("Não recebeu a chave pública do Lado A.")

        e_a, n_a = map(int, dados_pub_a.split(","))
        pub_a = (e_a, n_a)

        print(f"[LADO B] Chave Pública de A recebida: (e={e_a}, n={n_a})")
        print("[LADO B] Gerando chave simétrica de sessão AES-256...")

        chave_sessao_aes = os.urandom(32)
        chave_aes_hex = chave_sessao_aes.hex()

        chave_aes_cifrada_rsa = rsa_custom.cifrar_rsa(
            chave_aes_hex,
            pub_a
        )

        string_envio_chave = ",".join(map(str, chave_aes_cifrada_rsa))
        client.send(string_envio_chave.encode('utf-8'))

        print("[LADO B] Chave AES cifrada com RSA e enviada com segurança!")
        print(f"Chave de Sessão AES Estabelecida: {chave_aes_hex}")
        print("=" * 60)
        print("TÚNEL ATIVO — COMUNICAÇÃO DUPLA CRIPTOGRAFADA")
        print("=" * 60)

        while True:
            msg_enviar = input("[LADO B] Digite sua mensagem para A (ou 'sair'): ").strip()

            if not msg_enviar:
                msg_enviar = "..."

            msg_pad = pad(msg_enviar.encode('utf-8'))
            dados_cifrados = cifrar_cbc(
                msg_pad,
                chave_sessao_aes,
                IV_TUNEL
            )

            enviar_pacote_seguro(client, dados_cifrados)

            if msg_enviar.lower() == 'sair':
                print("\n[LADO B] Você encerrou a sessão.")
                break

            print("[LADO B] Mensagem cifrada enviada. Aguardando resposta de A...")

            dados_brutos = receber_pacote_seguro(client)

            if not dados_brutos:
                print("\n[LADO B] Conexão encerrada pelo Lado A.")
                break

            dados_limpos = decifrar_cbc(
                dados_brutos,
                chave_sessao_aes,
                IV_TUNEL
            )

            msg_recebida = dados_limpos.decode('utf-8', errors='ignore')

            if msg_recebida.lower() == 'sair':
                print("\n[LADO B] O Lado A encerrou a sessão do túnel.")
                break

            print(f"\n[INTERCEPTAÇÃO] Capturado no cabo (Hex): {dados_brutos.hex()[:40]}...")
            print(f"[LADO B] Mensagem decifrada de A: '{msg_recebida}'")
            print("-" * 50)

    except Exception as e:
        print(f"\nErro no protocolo do Lado B: {e}")

    client.close()