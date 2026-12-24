"""python teste_fabrica.py: confere a assinatura v2 do APK da fábrica (digest, assinatura RSA e certificado). Precisa do openssl."""
import hashlib
import io
import os
import shutil
import struct
import subprocess
import tempfile
import zipfile

from fabrica import criar_bloqueador

openssl = shutil.which("openssl")
if not openssl:
    print("fábrica assinatura: pulado, sem openssl")
    raise SystemExit(0)

ID_BLOCO_V2, RSA_PKCS1_SHA256 = 0x7109871A, 0x0103


def ler(dados, pos=0):
    tamanho = struct.unpack_from("<I", dados, pos)[0]
    return dados[pos + 4:pos + 4 + tamanho], pos + 4 + tamanho


def resumo_do_apk(apk, inicio_bloco, central, fim):
    registro = apk[fim:fim + 16] + struct.pack("<I", inicio_bloco) + apk[fim + 20:]
    pedacos = []
    for parte in (apk[:inicio_bloco], apk[central:fim], registro):
        for i in range(0, len(parte), 2 ** 20):
            t = parte[i:i + 2 ** 20]
            pedacos.append(hashlib.sha256(b"\xa5" + struct.pack("<I", len(t)) + t).digest())
    return hashlib.sha256(b"\x5a" + struct.pack("<I", len(pedacos)) + b"".join(pedacos)).digest()


def openssl_rodar(*args, entrada=None):
    return subprocess.run([openssl, *args], input=entrada, capture_output=True)


pacote = "com.exemplo.bloqueado"
apk = criar_bloqueador(pacote)
assert zipfile.ZipFile(io.BytesIO(apk)).namelist() == ["AndroidManifest.xml"]

fim = len(apk) - 22
assert apk[fim:fim + 4] == b"PK\x05\x06"
central = struct.unpack_from("<I", apk, fim + 16)[0]
assert apk[central - 16:central] == b"APK Sig Block 42"
tamanho = struct.unpack_from("<Q", apk, central - 24)[0]
inicio_bloco = central - tamanho - 8
assert struct.unpack_from("<Q", apk, inicio_bloco)[0] == tamanho
assert apk[:4] == b"PK\x03\x04" and apk[central:central + 4] == b"PK\x01\x02"

pares, pos = {}, inicio_bloco + 8
while pos < central - 24:
    tam, id_par = struct.unpack_from("<QI", apk, pos)
    pares[id_par] = apk[pos + 12:pos + 8 + tam]
    pos += 8 + tam
assert pos == central - 24 and list(pares) == [ID_BLOCO_V2], list(pares)

signatarios, _ = ler(pares[ID_BLOCO_V2])
signatario, resto = ler(signatarios)
assert resto == len(signatarios)
assinado, pos = ler(signatario)
assinaturas, pos = ler(signatario, pos)
publica, pos = ler(signatario, pos)
assert pos == len(signatario)

resumos, pos = ler(assinado)
certificados, pos = ler(assinado, pos)
atributos, pos = ler(assinado, pos)
assert pos == len(assinado) and atributos == b""

entrada, _ = ler(resumos)
algoritmo = struct.unpack_from("<I", entrada)[0]
resumo, _ = ler(entrada, 4)
assert algoritmo == RSA_PKCS1_SHA256
assert resumo == resumo_do_apk(apk, inicio_bloco, central, fim), "digest do conteúdo não confere"

certificado, _ = ler(certificados)
entrada, _ = ler(assinaturas)
assert struct.unpack_from("<I", entrada)[0] == RSA_PKCS1_SHA256
assinatura, _ = ler(entrada, 4)
assert len(assinatura) == 256

with tempfile.TemporaryDirectory() as pasta:
    def arquivo(nome, dados):
        caminho = os.path.join(pasta, nome)
        with open(caminho, "wb") as f:
            f.write(dados)
        return caminho

    cert = arquivo("cert.der", certificado)
    sig = arquivo("assinatura.bin", assinatura)
    pub = openssl_rodar("x509", "-inform", "DER", "-in", cert, "-pubkey", "-noout")
    assert pub.returncode == 0, pub.stderr
    chave = arquivo("chave.pem", pub.stdout)

    spki = openssl_rodar("pkey", "-pubin", "-in", chave, "-outform", "DER").stdout
    assert spki == publica, "chave pública do signatário difere da do certificado"

    ok = openssl_rodar("dgst", "-sha256", "-verify", chave, "-signature", sig, arquivo("assinado.bin", assinado))
    assert ok.returncode == 0 and b"Verified OK" in ok.stdout, ok.stdout + ok.stderr
    adulterado = openssl_rodar("dgst", "-sha256", "-verify", chave, "-signature", sig,
                               arquivo("adulterado.bin", assinado[:-1] + b"\1"))
    assert adulterado.returncode != 0, "assinatura aceitou dados alterados"

    pem = arquivo("cert.pem", openssl_rodar("x509", "-inform", "DER", "-in", cert).stdout)
    auto = openssl_rodar("verify", "-CAfile", pem, "-no_check_time", "-partial_chain", pem)
    assert auto.returncode == 0, auto.stdout + auto.stderr

adulterado = bytearray(apk)
adulterado[10] ^= 1
assert resumo_do_apk(bytes(adulterado), inicio_bloco, central, fim) != resumo, "digest não detectou alteração"
assert criar_bloqueador(pacote) != apk
print("fábrica assinatura ok")
