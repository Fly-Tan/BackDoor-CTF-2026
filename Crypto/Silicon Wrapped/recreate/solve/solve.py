#!/usr/bin/env python3
"""
Solver for the locally recreated Silicon Wrapped service.

The HELPER_DATA is the (7,4) Hamming codeword stream of the 128-bit RO-PUF key,
so decoding each codeword yields the AES-like key K directly. With K we decrypt
WRAPPED_CT under Ascon-AEAD128 (AD = SILICON_WRAPPED_26) and submit the secret.

Usage: python3 solve.py [host] [port]
"""
import socket, sys, json
sys.path.insert(0, '../server')
from ascon import ascon_decrypt

HOST = sys.argv[1] if len(sys.argv) > 1 else '127.0.0.1'
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 6006

def dec4(cw):
    p1=(cw>>6)&1; p2=(cw>>5)&1; d3=(cw>>4)&1
    p3=(cw>>3)&1; d2=(cw>>2)&1; d1=(cw>>1)&1; d0=cw&1
    s1=p1^d3^d2^d0; s2=p2^d3^d1^d0; s3=p3^d2^d1^d0
    syn=(s1<<2)|(s2<<1)|s3
    flip={6:6,5:5,3:4,7:3,4:2,2:1,1:0}.get(syn)
    if flip is not None: cw^=1<<flip
    return (((cw>>4)&1)<<3)|(((cw>>2)&1)<<2)|(((cw>>1)&1)<<1)|(cw&1)

class C:
    def __init__(self):
        self.s=socket.create_connection((HOST,PORT),timeout=10); self.s.settimeout(2)
        self.buf=b''
    def read(self,t=4):
        import time
        d=b''; end=time.time()+t
        while time.time()<end:
            try:
                x=self.s.recv(65536)
                if not x: break
                d+=x
            except socket.timeout: pass
        self.buf+=d; return d.decode('latin-1','replace')
    def cmd(self,c,t=4):
        self.read(0.3)
        self.s.sendall((c+'\n').encode())
        return self.read(t)

def main():
    c=C(); c.read(0.5)
    meta=json.loads(c.cmd('WRAPPED').strip().splitlines()[0])
    helper=bytes.fromhex(meta['helper_data'])
    # Hamming-decode each codeword -> 32 nibbles -> 16 key bytes
    nibbles=[dec4(b) for b in helper]
    key=bytes(nibbles[i]|(nibbles[i+1]<<4) for i in range(0,32,2))
    nonce=bytes.fromhex(meta['wrapped_nonce'])
    ct=bytes.fromhex(meta['wrapped_ct']); tag=bytes.fromhex(meta['wrapped_tag'])
    pt,ok=ascon_decrypt(key,nonce,b'SILICON_WRAPPED_26',ct,tag)
    print('[*] helper -> key:',key.hex())
    print('[*] Ascon tag valid:',ok)
    print('[*] recovered secret:',pt.decode('latin-1','replace'))
    print(c.cmd('SUBMIT '+pt.decode('latin-1','replace')))

if __name__=='__main__': main()
