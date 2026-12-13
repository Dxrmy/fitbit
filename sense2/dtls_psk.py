"""DTLS 1.2 PSK server (ctypes -> OpenSSL 3) used by the Sense 2 Golden Gate client.

No secrets are stored here. PSK identities are read from the environment:

    SENSE2_MD_ID / SENSE2_MD_KEY      primary  MD- identity and 16-byte hex key
    SENSE2_MD2_ID / SENSE2_MD2_KEY    secondary MD- identity (next rotation)
    SENSE2_ALLOW_BOOTSTRAP=1          also accept the public BOOTSTRAP key

See GUIDE.md for how the MD- identities are obtained from the phone app.
"""
import ctypes, glob, os, shutil, socket, subprocess, sys, time
from ctypes import c_void_p, c_int, c_uint, c_char_p, c_size_t, POINTER, c_ubyte, CFUNCTYPE


def _find_openssl_dir():
    for d in (os.path.dirname(sys.executable),
              os.path.join(sys.base_prefix, "DLLs"),
              os.path.join(sys.base_prefix, "Library", "bin")):
        if glob.glob(os.path.join(d, "libssl-3*.dll")):
            return d
    for d in os.environ.get("PATH", "").split(os.pathsep):
        if d and glob.glob(os.path.join(d, "libssl-3*.dll")):
            return d
    raise RuntimeError("libssl-3.dll not found; install OpenSSL 3 or use a Python built with it")


DLL = _find_openssl_dir()
ssl = ctypes.CDLL(os.path.join(DLL, "libssl-3.dll"))
crypto = ctypes.CDLL(os.path.join(DLL, "libcrypto-3.dll"))

BOOTSTRAP = bytes.fromhex("810654e336adcab0a03c60f74aa0b6fb")

PSK_CB = CFUNCTYPE(c_uint, c_void_p, c_char_p, POINTER(c_ubyte), c_uint)
identities_seen = []


def get_psk_map():
    m = {}
    for id_env, key_env in [("SENSE2_MD_ID", "SENSE2_MD_KEY"), ("SENSE2_MD2_ID", "SENSE2_MD2_KEY")]:
        kid = os.environ.get(id_env, "").strip()
        khex = os.environ.get(key_env, "").strip()
        if kid and khex:
            m[kid.encode()] = bytes.fromhex(khex)
    if os.environ.get("SENSE2_ALLOW_BOOTSTRAP", "1") == "1":
        m[b"BOOTSTRAP"] = BOOTSTRAP
    return m


def _psk_cb(ssl_ptr, identity, psk, max_len):
    idb = identity or b""
    identities_seen.append(idb)
    print(f"[psk] identity={idb!r} max_len={max_len}", flush=True)
    key = get_psk_map().get(idb)
    if key is None:
        return 0
    n = min(len(key), max_len)
    ctypes.memmove(psk, key, n)
    return n


_cb = PSK_CB(_psk_cb)

ssl.DTLS_server_method.restype = c_void_p
ssl.SSL_CTX_new.argtypes = [c_void_p]; ssl.SSL_CTX_new.restype = c_void_p
ssl.SSL_CTX_set_cipher_list.argtypes = [c_void_p, c_char_p]; ssl.SSL_CTX_set_cipher_list.restype = c_int
ssl.SSL_CTX_set_psk_server_callback.argtypes = [c_void_p, PSK_CB]
ssl.SSL_new.argtypes = [c_void_p]; ssl.SSL_new.restype = c_void_p
ssl.SSL_set_accept_state.argtypes = [c_void_p]
ssl.SSL_set_bio.argtypes = [c_void_p, c_void_p, c_void_p]
ssl.SSL_do_handshake.argtypes = [c_void_p]; ssl.SSL_do_handshake.restype = c_int
ssl.SSL_get_error.argtypes = [c_void_p, c_int]; ssl.SSL_get_error.restype = c_int
ssl.SSL_read.argtypes = [c_void_p, c_char_p, c_int]; ssl.SSL_read.restype = c_int
ssl.SSL_write.argtypes = [c_void_p, c_char_p, c_int]; ssl.SSL_write.restype = c_int
ssl.SSL_free.argtypes = [c_void_p]
ssl.SSL_CTX_free.argtypes = [c_void_p]
crypto.BIO_s_mem.restype = c_void_p
crypto.BIO_new.argtypes = [c_void_p]; crypto.BIO_new.restype = c_void_p
crypto.BIO_write.argtypes = [c_void_p, c_char_p, c_int]; crypto.BIO_write.restype = c_int
crypto.BIO_read.argtypes = [c_void_p, c_char_p, c_int]; crypto.BIO_read.restype = c_int
crypto.BIO_ctrl_pending.argtypes = [c_void_p]; crypto.BIO_ctrl_pending.restype = c_size_t


class DtlsPskServer:
    """Minimal DTLS 1.2 PSK *server* driving OpenSSL through memory BIOs.

    The watch is the DTLS client, so we accept the handshake. Feed it inbound
    datagrams with feed(), poll handshake(), and read outbound bytes from
    drain(). After handshaked is True, use write()/read() for CoAP payloads.
    """

    def __init__(self, cipher="PSK-AES128-CCM:PSK-AES128-GCM-SHA256"):
        self.ctx = ssl.SSL_CTX_new(ssl.DTLS_server_method())
        assert self.ctx
        assert ssl.SSL_CTX_set_cipher_list(self.ctx, cipher.encode()) == 1
        ssl.SSL_CTX_set_psk_server_callback(self.ctx, _cb)
        self.ssl = ssl.SSL_new(self.ctx)
        ssl.SSL_set_accept_state(self.ssl)
        self.rbio = crypto.BIO_new(crypto.BIO_s_mem())
        self.wbio = crypto.BIO_new(crypto.BIO_s_mem())
        ssl.SSL_set_bio(self.ssl, self.rbio, self.wbio)
        self.handshaked = False

    def feed(self, datagram: bytes):
        crypto.BIO_write(self.rbio, datagram, len(datagram))

    def drain(self) -> bytes:
        out = []
        while True:
            pend = crypto.BIO_ctrl_pending(self.wbio)
            if pend <= 0:
                break
            buf = ctypes.create_string_buffer(pend)
            n = crypto.BIO_read(self.wbio, buf, pend)
            if n <= 0:
                break
            out.append(buf.raw[:n])
        return b"".join(out)

    def handshake(self) -> int:
        r = ssl.SSL_do_handshake(self.ssl)
        if r == 1:
            self.handshaked = True
        return r

    def write(self, data: bytes) -> int:
        return ssl.SSL_write(self.ssl, data, len(data))

    def read(self, n=4096):
        buf = ctypes.create_string_buffer(n)
        r = ssl.SSL_read(self.ssl, buf, n)
        if r > 0:
            return buf.raw[:r]
        return None


def local_test():
    """Loop the server against `openssl s_client` to sanity-check a build."""
    ossl = shutil.which("openssl")
    if not ossl:
        print("openssl not found; skipping local test")
        return
    srv = DtlsPskServer()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 45684))
    sock.setblocking(False)
    proc = subprocess.Popen([ossl, "s_client", "-dtls1_2", "-psk", BOOTSTRAP.hex(),
                             "-psk_identity", "BOOTSTRAP", "-cipher", "PSK-AES128-CCM",
                             "-connect", "127.0.0.1:45684"],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    peer = None
    t_end = time.time() + 15
    sent_hello = False
    try:
        while time.time() < t_end:
            out = srv.drain()
            if out and peer:
                sock.sendto(out, peer)
            try:
                data, addr = sock.recvfrom(4096)
                peer = addr
                srv.feed(data)
                srv.handshake()
            except BlockingIOError:
                pass
            if srv.handshaked and not sent_hello:
                srv.write(b"hello-from-server")
                sent_hello = True
            if srv.handshaked:
                app = srv.read()
                if app:
                    print("[server] app data:", app, flush=True)
                    break
            time.sleep(0.02)
    finally:
        out = srv.drain()
        if out and peer:
            sock.sendto(out, peer)
        proc.terminate()
        try:
            o, _ = proc.communicate(timeout=3)
        except Exception:
            proc.kill(); o = b""
        print("[s_client output]\n", o.decode("utf-8", "replace")[:1500], flush=True)
        print("handshaked:", srv.handshaked, "identities:", identities_seen, flush=True)


if __name__ == "__main__":
    local_test()
