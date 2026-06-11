import os
import sys

try:
    import sha256
    import crypto as crypto_manual
    import rsa_custom
    import tunnel_demo
except ImportError as e:
    print(f"Erro ao importar módulos manuais: {e}")

try:
    import crypto
    import autenticador
except ImportError as e:
    print(f"Erro ao importar módulos: {e}")

def limpar_tela():
    os.system("cls" if os.name == "nt" else "clear")

def menu_fase1():
    while True:
        limpar_tela()
        print("FASE 1: ALGORITMOS MANUAIS")
        print("[1] Testar SHA-256 Manual")
        print("[2] Testar AES-256-CBC Manual")
        print("[3] Testar RSA Manual")
        print("[4] Testar Simulação de Tunneling")
        print("[0] Voltar ao Menu Principal")

        opcao = input("Escolha uma opção: ")

        if opcao == "1":
            print("\n--- TESTE SHA-256 MANUAL ---")
            texto1 = input("Digite o primeiro texto: ")
            texto2 = input("Digite o segundo texto: ")

            hash1 = sha256.sha_256(texto1.encode()).hex()
            hash2 = sha256.sha_256(texto2.encode()).hex()

            print(f"\nHash 1: {hash1}")
            print(f"Hash 2: {hash2}")
            input("\nPressione Enter para continuar...")

        elif opcao == "2":
            print("\n--- TESTE AES-256-CBC MANUAL ---")
            texto = input("Digite o texto secreto: ")
            senha = input("Digite a senha de criptografia: ")

            salt = os.urandom(16)
            iv = os.urandom(16)
            chave = crypto_manual.derivar_chave(senha, salt)
            texto_pad = crypto_manual.pad(texto.encode())
            cifrado = crypto_manual.cifrar_cbc(texto_pad, chave, iv)

            print(f"\nTexto Cifrado (Hex): {cifrado.hex()}")

            try:
                decifrado = crypto_manual.decifrar_cbc(cifrado, chave, iv).decode()
                print(f"Texto Decifrado: {decifrado}")
            except Exception as e:
                print(f"Erro ao decifrar: {e}")

            input("\nPressione Enter para continuar...")

        elif opcao == "3":
            print("\n--- TESTE RSA MANUAL ---")
            pub, priv = rsa_custom.gerar_chaves()

            print(f"Chave Pública (e, n): {pub}")
            print(f"Chave Privada (d, n): {priv}")

            msg = input("\nDigite uma mensagem curta: ")
            cifrado = rsa_custom.cifrar_rsa(msg, pub)

            print(f"Cifrado: {cifrado}")

            decifrado = rsa_custom.decifrar_rsa(cifrado, priv)
            print(f"Decifrado: '{decifrado}'")

            input("\nPressione Enter para continuar...")

        elif opcao == "4":
            print("\n--- SIMULAÇÃO DE TÚNEL BIDIRECIONAL ---")
            print("Abra dois terminais nesta pasta.")
            print("[1] Iniciar como LADO A")
            print("[2] Iniciar como LADO B")

            papel = input("Escolha o papel deste terminal: ").strip()

            if papel == "1":
                tunnel_demo.rodar_servidor_tunel()
            elif papel == "2":
                tunnel_demo.rodar_cliente_tunel()
            else:
                print("Opção inválida.")

            print("\nSessão de túnel finalizada.")
            input("\nPressione Enter para voltar ao menu...")

        elif opcao == "0":
            break

def menu_fase2():
    while True:
        limpar_tela()
        print("==================================================")
        print("FASE 2: INTEGRAÇÃO DOS COMPONENTES")
        print("==================================================")
        print("[1] Gerar e exibir par de chaves RSA")
        print("[2] Testar Autenticador de Documentos")
        print("[3] Testar Criptografia AES-CBC")
        print("[0] Voltar ao Menu Principal")
        print("==================================================")

        opcao = input("Escolha uma opção: ")

        if opcao == "1":
            print("\n--- GERANDO PAR DE CHAVES RSA ---")

            pub, priv = rsa_custom.gerar_chaves()

            print(f"Chave Pública (e, n): {pub}")
            print(f"Chave Privada (d, n): {priv}")

            input("\nPressione Enter para continuar...")

        elif opcao == "2":
            print("\n--- TESTE AUTENTICADOR DE DOCUMENTOS ---")

            pub, priv = rsa_custom.gerar_chaves()
            conteudo = input("Digite o conteúdo do documento: ")

            caminho_tmp = "_doc_tmp.txt"

            with open(caminho_tmp, "w", encoding="utf-8") as f:
                f.write(conteudo)

            assinatura = autenticador.assinar_documento(caminho_tmp, priv)

            print(f"\nAssinatura: {assinatura[:5]}...")

            valido = autenticador.verificar_autenticidade(
                caminho_tmp,
                assinatura,
                pub
            )

            print(f"Documento original autêntico? {valido}")

            with open(caminho_tmp, "w", encoding="utf-8") as f:
                f.write(conteudo + " [ADULTERADO]")

            valido_fraude = autenticador.verificar_autenticidade(
                caminho_tmp,
                assinatura,
                pub
            )

            print(f"Após adulteração é autêntico? {valido_fraude}")

            os.remove(caminho_tmp)

            input("\nPressione Enter para continuar...")

        elif opcao == "3":
            print("\n--- TESTE AES-256-CBC ---")

            chave_sessao = os.urandom(32)
            iv = os.urandom(16)

            print(f"Chave AES: {chave_sessao.hex()[:32]}...")

            msg = input("\nDigite a mensagem para o túnel: ")

            cifrado = crypto_manual.cifrar_cbc(
                crypto_manual.pad(msg.encode()),
                chave_sessao,
                iv
            )

            print(f"Cifrado (hex): {cifrado.hex()[:40]}...")

            decifrado = crypto_manual.decifrar_cbc(
                cifrado,
                chave_sessao,
                iv
            ).decode()

            print(f"Decifrado: '{decifrado}'")
            print(f"Roundtrip correto: {decifrado == msg}")

            input("\nPressione Enter para continuar...")

        elif opcao == "0":
            break

def main():
    while True:
        limpar_tela()

        print("==================================================")
        print("PAINEL GERAL DE EXPERIMENTOS CRIPTO")
        print("==================================================")
        print("[1] Acessar Testes de Algoritmos Manuais")
        print("[2] Acessar Testes de Integração")
        print("[0] Sair do Programa")
        print("==================================================")

        opcao = input("Escolha o ambiente de testes: ")

        if opcao == "1":
            menu_fase1()
        elif opcao == "2":
            menu_fase2()
        elif opcao == "0":
            print("\nEncerrando painel...")
            break

if __name__ == "__main__":
    main()