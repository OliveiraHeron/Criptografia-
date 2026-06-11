import argparse
import sys

H_0_words = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]

def H_0() -> list[int]:
    return H_0_words.copy()

K = bytearray.fromhex(
    '428a2f98 71374491 b5c0fbcf e9b5dba5 3956c25b 59f111f1 923f82a4 ab1c5ed5'
    'd807aa98 12835b01 243185be 550c7dc3 72be5d74 80deb1fe 9bdc06a7 c19bf174'
    'e49b69c1 efbe4786 0fc19dc6 240ca1cc 2de92c6f 4a7484aa 5cb0a9dc 76f988da'
    '983e5152 a831c66d b00327c8 bf597fc7 c6e00bf3 d5a79147 06ca6351 14292967'
    '27b70a85 2e1b2138 4d2c6dfc 53380d13 650a7354 766a0abb 81c2c92e 92722c85'
    'a2bfe8a1 a81a664b c24b8b70 c76c51a3 d192e819 d6990624 f40e3585 106aa070'
    '19a4c116 1e376c08 2748774c 34b0bcb5 391c0cb3 4ed8aa4a 5b9cca4f 682e6ff3'
    '748f82ee 78a5636f 84c87814 8cc70208 90befffa a4506ceb bef9a3f7 c67178f2'
    .replace(' ', '')
)

def _int_from_bytes(x: bytes) -> int:
    return int.from_bytes(x, 'big')

K_256 = [_int_from_bytes(K[i*4:(i+1)*4]) for i in range(len(K) // 4)]

MASK32 = 0xffffffff

def _pad_and_parse(message: bytes) -> list[list[int]]:
    l = len(message) * 8
    n_zeros = (512 - (l + 64 + 1)) % 512

    message += b'\x80'
    message += b'\x00' * ((n_zeros - 7) // 8)
    message += l.to_bytes(8, 'big')

    block_byte_length = 64
    word_count = 16
    N = len(message) // block_byte_length

    return [
        [
            _int_from_bytes(
                message[i*block_byte_length + j*4:
                        i*block_byte_length + (j+1)*4]
            )
            for j in range(word_count)
        ]
        for i in range(N)
    ]

def _shr(x: int, n: int) -> int:
    return x >> n

def _rotr(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & MASK32

def _Sig_0(x: int) -> int:
    return _rotr(x, 2) ^ _rotr(x, 13) ^ _rotr(x, 22)

def _Sig_1(x: int) -> int:
    return _rotr(x, 6) ^ _rotr(x, 11) ^ _rotr(x, 25)

def _sig_0(x: int) -> int:
    return _rotr(x, 7) ^ _rotr(x, 18) ^ _shr(x, 3)

def _sig_1(x: int) -> int:
    return _rotr(x, 17) ^ _rotr(x, 19) ^ _shr(x, 10)

def _Ch(x: int, y: int, z: int) -> int:
    return (x & y) ^ (~x & z)

def _Maj(x: int, y: int, z: int) -> int:
    return (x & y) ^ (x & z) ^ (y & z)

def sha_256(message: bytes) -> bytes:
    H = H_0()
    blocks = _pad_and_parse(message)

    for block in blocks:
        W = block[:]

        for t in range(16, 64):
            W.append(
                (_sig_1(W[t-2]) + W[t-7] +
                 _sig_0(W[t-15]) + W[t-16]) & MASK32
            )

        a, b, c, d, e, f, g, h = H

        for t in range(64):
            T1 = (h + _Sig_1(e) + _Ch(e, f, g) + K_256[t] + W[t]) & MASK32
            T2 = (_Sig_0(a) + _Maj(a, b, c)) & MASK32

            h = g
            g = f
            f = e
            e = (d + T1) & MASK32
            d = c
            c = b
            b = a
            a = (T1 + T2) & MASK32

        H = [(H[i] + v) & MASK32 for i, v in enumerate([a, b, c, d, e, f, g, h])]

    return b''.join(h.to_bytes(4, 'big') for h in H)

def read_file(path: str) -> bytes:
    with open(path, 'rb') as f:
        return f.read()

def hash_to_hex(digest: bytes) -> str:
    return digest.hex()

def generate_hash(file_path: str) -> None:
    data = read_file(file_path)
    hex_hash = hash_to_hex(sha_256(data))
    print(f"Arquivo : {file_path}")
    print(f"SHA-256 : {hex_hash}")

def verify_hash(file_path: str, expected_hex: str) -> None:
    data = read_file(file_path)
    computed = hash_to_hex(sha_256(data))
    expected_hex = expected_hex.lower()

    print(f"Arquivo   : {file_path}")
    print(f"Esperado  : {expected_hex}")
    print(f"Calculado : {computed}")

    if computed == expected_hex:
        print("Arquivo AUTÊNTICO — o hash confere.")
    else:
        print("Arquivo INVÁLIDO — o hash NÃO confere.")
        sys.exit(1)

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Ferramenta SHA-256"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    gen_parser = subparsers.add_parser("generate", aliases=["gen"])
    gen_parser.add_argument("file")

    ver_parser = subparsers.add_parser("verify", aliases=["ver"])
    ver_parser.add_argument("file")
    ver_parser.add_argument("hash")

    args = parser.parse_args()

    try:
        if args.command in ("generate", "gen"):
            generate_hash(args.file)
        elif args.command in ("verify", "ver"):
            if len(args.hash) != 64:
                print("Hash inválido")
                sys.exit(1)
            verify_hash(args.file, args.hash)
    except FileNotFoundError:
        print(f"Erro: arquivo '{args.file}' não encontrado.")
        sys.exit(1)

if __name__ == "__main__":
    main()