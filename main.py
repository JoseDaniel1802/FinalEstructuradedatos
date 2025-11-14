from __future__ import annotations
import rsa, sys, binascii
from collections import Counter
import heapq

def fnv1(data: bytes) -> int:
    h = 0x811c9dc5
    for b in data:
        h = (h * 0x01000193) % (1 << 32)
        h ^= b
    return h & 0xffffffff

class Node:
    __slots__=("freq","sym","left","right")
    def __init__(self,f,s=None,l=None,r=None):
        self.freq=f; self.sym=s; self.left=l; self.right=r
    def __lt__(self,o): return self.freq<o.freq

def build_tree(freqs):
    if not freqs: return None
    h=[Node(f,s) for s,f in freqs.items()]
    heapq.heapify(h)
    if len(h)==1:
        o=heapq.heappop(h)
        return Node(o.freq,None,o,None)
    while len(h)>1:
        a=heapq.heappop(h); b=heapq.heappop(h)
        heapq.heappush(h,Node(a.freq+b.freq,None,a,b))
    return h[0]

def code_lengths(root):
    res={}
    def dfs(n,d):
        if n.sym is not None:
            res[n.sym]=max(1,d); return
        if n.left: dfs(n.left,d+1)
        if n.right: dfs(n.right,d+1)
    dfs(root,0)
    return res

def canonical_codes(lengths):
    items=sorted(lengths.items(),key=lambda kv:(kv[1],kv[0]))
    codes={}; c=0; pl=0
    for s,L in items:
        if L!=pl:
            c <<= (L-pl); pl=L
        codes[s]=format(c,f"0{L}b")
        c+=1
    return codes

def encode_bitstring(data,codes):
    return "".join(codes[b] for b in data)

def bits_to_bytes(bitstr):
    pad=(8-(len(bitstr)%8))%8
    if pad: bitstr+="0"*pad
    out=bytearray()
    for i in range(0,len(bitstr),8):
        out.append(int(bitstr[i:i+8],2))
    return bytes(out),pad

def bytes_to_bits(payload,pad):
    bits="".join(f"{b:08b}" for b in payload)
    return bits[:-pad] if pad else bits

def huff_compress_text(msg:str):
    data=msg.encode("utf-8")
    freqs=Counter(data)
    root=build_tree(freqs)
    lengths=code_lengths(root)
    codes=canonical_codes(lengths)
    bits=encode_bitstring(data,codes)
    payload,pad=bits_to_bytes(bits)
    tbl=sorted(lengths.items())
    return tbl,pad,payload,len(data)

def huff_decompress_text(tbl,pad,payload,original_len):
    items=sorted(tbl,key=lambda kv:(kv[1],kv[0]))
    c=0; pl=0; cmap={}
    for s,L in items:
        if L!=pl:
            c <<= (L-pl); pl=L
        cmap[format(c,f"0{L}b")]=s
        c+=1
    bits=bytes_to_bits(payload,pad)
    out=bytearray(); acc=""
    for b in bits:
        acc+=b
        if acc in cmap:
            out.append(cmap[acc]); acc=""
            if len(out)==original_len:
                break
    return out.decode("utf-8")

msg=""
msg_hash=None
comp_tbl=None
comp_pad=None
comp_payload=None
comp_len=None
priv=None
pub=None
firma=None

envio = {
    "tabla": None,
    "pad": None,
    "payload": None,
    "len": None,
    "firma": None,
    "clave_publica": None
}

recibido_msg = ""

while True:
    print("\n=== MENÚ ===")
    print("1. Ingresar mensaje")
    print("2. Calcular hash FNV-1")
    print("3. Comprimir mensaje")
    print("4. Firmar el hash con clave privada RSA")
    print("5. Simular envío")
    print("6. Descomprimir mensaje recibido")
    print("7. Verificar autenticidad")
    print("0. Salir")
    op=input("Opción: ")

    if op=="0":
        break

    elif op=="1":
        msg=input("Ingrese mensaje: ")

    elif op=="2":
        if not msg:
            print("No hay mensaje.")
            continue
        msg_hash=fnv1(msg.encode())
        print("Hash FNV-1:",hex(msg_hash))

    elif op=="3":
        if msg_hash is None:
            print("Calcule hash primero.")
            continue
        comp_tbl,comp_pad,comp_payload,comp_len=huff_compress_text(msg)
        original_bytes = len(msg.encode())
        compressed_bytes = len(comp_payload)
        print("Tamaño original:", original_bytes, "bytes")
        print("Tamaño comprimido:", compressed_bytes, "bytes")

    elif op=="4":
        if msg_hash is None:
            print("Primero calcule hash.")
            continue
        pub, priv = rsa.newkeys(1024)
        firma = rsa.sign(str(msg_hash).encode(), priv, "SHA-1")

        print("\n=== FIRMA DIGITAL ===")
        print(binascii.hexlify(firma).decode())
        print("\n=== CLAVE PÚBLICA ===")
        print(pub.save_pkcs1().decode())
        print("=== CLAVE PRIVADA ===")
        print(priv.save_pkcs1().decode())

    elif op=="5":
        if firma is None or comp_payload is None:
            print("Primero firme y comprima.")
            continue

        envio["tabla"] = comp_tbl
        envio["pad"] = comp_pad
        envio["payload"] = comp_payload
        envio["len"] = comp_len
        envio["firma"] = firma
        envio["clave_publica"] = pub

        print("Envío simulado almacenado en memoria.")

    elif op=="6":
        if envio["payload"] is None:
            print("Nada recibido.")
            continue

        print("\n=== DATOS RECIBIDOS ===")
        print("Tabla Huffman:", envio["tabla"])
        print("Padding:", envio["pad"])
        print("Bytes comprimidos:", envio["payload"])
        print("Longitud original:", envio["len"])

        recibido_msg = huff_decompress_text(
            envio["tabla"],
            envio["pad"],
            envio["payload"],
            envio["len"]
        )

        print("\nMensaje descomprimido:")
        print(recibido_msg)

    elif op=="7":
        if recibido_msg == "":
            print("Primero descomprima el mensaje (opción 6).")
            continue

        rh = fnv1(recibido_msg.encode())

        try:
            rsa.verify(str(rh).encode(), envio["firma"], envio["clave_publica"])
            print("Mensaje auténtico y no modificado.")
        except:
            print("Mensaje alterado o firma no válida.")
