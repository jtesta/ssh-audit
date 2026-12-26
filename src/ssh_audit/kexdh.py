"""
   The MIT License (MIT)

   Copyright (C) 2017-2026 Joe Testa (jtesta@positronsecurity.com)
   Copyright (C) 2017 Andris Raugulis (moo@arthepsy.eu)

   Permission is hereby granted, free of charge, to any person obtaining a copy
   of this software and associated documentation files (the "Software"), to deal
   in the Software without restriction, including without limitation the rights
   to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
   copies of the Software, and to permit persons to whom the Software is
   furnished to do so, subject to the following conditions:

   The above copyright notice and this permission notice shall be included in
   all copies or substantial portions of the Software.

   THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
   IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
   FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
   AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
   LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
   OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
   THE SOFTWARE.
"""
import binascii
import os
import random
import struct
import traceback

# pylint: disable=unused-import
from typing import Dict, List, Set, Sequence, Tuple, Iterable  # noqa: F401
from typing import Callable, Optional, Union, Any  # noqa: F401

from ssh_audit.outputbuffer import OutputBuffer
from ssh_audit.protocol import Protocol
from ssh_audit.ssh_socket import SSH_Socket


class KexDHException(Exception):
    pass


class KexDH:  # pragma: nocover
    def __init__(self, out: 'OutputBuffer', kex_name: str, hash_alg: str, g: int, p: int) -> None:
        self.out = out
        self.__kex_name = kex_name  # pylint: disable=unused-private-member
        self.__hash_alg = hash_alg  # pylint: disable=unused-private-member
        self.__g = 0
        self.__p = 0
        self.__q = 0
        self.__x = 0
        self.__e = 0
        self.set_params(g, p)

        self.__ed25519_pubkey: Optional[bytes] = None  # pylint: disable=unused-private-member
        self.__hostkey_type = ''
        self.__hostkey_e = 0  # pylint: disable=unused-private-member
        self.__hostkey_n = 0  # pylint: disable=unused-private-member
        self.__hostkey_n_len = 0  # Length of the host key modulus.
        self.__ca_key_type = ''  # Type of CA key ('ssh-rsa', etc).
        self.__ca_n_len = 0  # Length of the CA key modulus (if hostkey is a cert).

    def set_params(self, g: int, p: int) -> None:
        self.__g = g
        self.__p = p
        self.__q = (self.__p - 1) // 2
        self.__x = 0
        self.__e = 0

    def send_init(self, s: SSH_Socket, init_msg: int = Protocol.MSG_KEXDH_INIT) -> None:
        r = random.SystemRandom()
        self.__x = r.randrange(2, self.__q)
        self.__e = pow(self.__g, self.__x, self.__p)
        s.write_byte(init_msg)
        s.write_mpint2(self.__e)
        s.send_packet()

    # Parse a KEXDH_REPLY or KEXDH_GEX_REPLY message from the server.  This
    # contains the host key, among other things.  Function returns the host
    # key blob (from which the fingerprint can be calculated).
    def recv_reply(self, s: 'SSH_Socket', parse_host_key_size: bool = True) -> Optional[bytes]:
        # Reset the CA info, in case it was set from a prior invocation.
        self.__hostkey_type = ''
        self.__hostkey_e = 0  # pylint: disable=unused-private-member
        self.__hostkey_n = 0  # pylint: disable=unused-private-member
        self.__hostkey_n_len = 0
        self.__ca_key_type = ''
        self.__ca_n_len = 0

        packet_type, payload = s.read_packet()

        # Skip any & all MSG_DEBUG messages.
        while packet_type == Protocol.MSG_DEBUG:
            packet_type, payload = s.read_packet()

        if packet_type != -1 and packet_type not in [Protocol.MSG_KEXDH_REPLY, Protocol.MSG_KEXDH_GEX_REPLY]:  # pylint: disable=no-else-raise
            raise KexDHException('Expected MSG_KEXDH_REPLY (%d) or MSG_KEXDH_GEX_REPLY (%d), but got %d instead.' % (Protocol.MSG_KEXDH_REPLY, Protocol.MSG_KEXDH_GEX_REPLY, packet_type))
        elif packet_type == -1:
            # A connection error occurred.  We can't parse anything, so just
            # return.  The host key modulus (and perhaps certificate modulus)
            # will remain at length 0.
            self.out.d("KexDH.recv_reply(): received package_type == -1.")
            return None

        # Get the host key blob, F, and signature.
        ptr = 0
        hostkey, _, ptr = KexDH.__get_bytes(payload, ptr)

        # If we are not supposed to parse the host key size (i.e.: it is a type that is of fixed size such as ed25519), then stop here.
        if not parse_host_key_size:
            return hostkey

        _, _, ptr = KexDH.__get_bytes(payload, ptr)
        _, _, ptr = KexDH.__get_bytes(payload, ptr)

        # Now pick apart the host key blob.
        # Get the host key type (i.e.: 'ssh-rsa', 'ssh-ed25519', etc).
        # This is common to all host key types, they start with the identifier
        ptr = 0
        hostkey_type, _, ptr = KexDH.__get_bytes(hostkey, ptr)
        self.__hostkey_type = hostkey_type.decode('ascii')
        self.out.d("Parsing host key type: %s" % self.__hostkey_type)

        # Parse the host key based on their types
        if self.__hostkey_type == "ssh-rsa":
            ptr = self.__parse_ssh_rsa(hostkey, ptr)
        elif self.__hostkey_type.startswith("ssh-rsa-cert-v0"):
            ptr = self.__parse_ssh_cert(hostkey, ptr, self.__parse_ssh_rsa)
        elif self.__hostkey_type == "ssh-ed25519":
            ptr = self.__parse_ssh_ed25519(hostkey, ptr)
        elif self.__hostkey_type.startswith("ssh-ed25519-cert"):
            ptr = self.__parse_ssh_cert(hostkey, ptr, self.__parse_ssh_ed25519)
        elif self.__hostkey_type == "ssh-ed448":
            ptr = self.__parse_ssh_ed448(hostkey, ptr)
        elif self.__hostkey_type.startswith("ssh-ed448-cert"):
            ptr = self.__parse_ssh_cert(hostkey, ptr, self.__parse_ssh_ed448)
        elif self.__hostkey_type == "ssh-mldsa44-ed25519":
            ptr = self.__parse_ssh_mldsa44_ed25519(hostkey, ptr)
        elif self.__hostkey_type.startswith("ecdsa-sha2-nistp") and ("-cert" not in self.__hostkey_type):
            ptr = self.__parse_ssh_ecdsa_sha2_nistp(hostkey, ptr)
        elif self.__hostkey_type.startswith("ecdsa-sha2-nistp"):
            ptr = self.__parse_ssh_cert(hostkey, ptr, self.__parse_ssh_ecdsa_sha2_nistp)

        return hostkey

    def __parse_ca_key(self, hostkey: bytes, hostkey_type: str, ptr: int) -> Tuple[str, int]:
        ca_key_type = ''
        ca_key_n_len = 0

        # If this is a certificate, continue parsing to extract the CA type and key length.  Even though a hostkey type might be 'ssh-ed25519-cert-v01@openssh.com', its CA may still be RSA.
        # if hostkey_type.startswith('ssh-rsa-cert-v0') or hostkey_type.startswith('ssh-ed25519-cert-v0'):
        self.out.d("Parsing CA for hostkey type [%s]..." % hostkey_type)

        # Skip over the serial number.
        ptr += 8

        # Get the certificate type.
        cert_type = int(binascii.hexlify(hostkey[ptr:ptr + 4]), 16)
        ptr += 4

        # Only SSH2_CERT_TYPE_HOST (2) makes sense in this context.
        if cert_type == 2:

            # Skip the key ID (this is the serial number of the
            # certificate).
            key_id, key_id_len, ptr = KexDH.__get_bytes(hostkey, ptr)  # pylint: disable=unused-variable

            # The principles, which are... I don't know what.
            principles, principles_len, ptr = KexDH.__get_bytes(hostkey, ptr)  # pylint: disable=unused-variable

            # Skip over the timestamp that this certificate is valid after.
            ptr += 8

            # Skip over the timestamp that this certificate is valid before.
            ptr += 8

            # TODO: validate the principles, and time range.

            # The critical options.
            critical_options, critical_options_len, ptr = KexDH.__get_bytes(hostkey, ptr)  # pylint: disable=unused-variable

            # Certificate extensions.
            extensions, extensions_len, ptr = KexDH.__get_bytes(hostkey, ptr)  # pylint: disable=unused-variable

            # Another nonce.
            nonce, nonce_len, ptr = KexDH.__get_bytes(hostkey, ptr)  # pylint: disable=unused-variable

            # Finally, we get to the CA key.
            ca_key, ca_key_len, ptr = KexDH.__get_bytes(hostkey, ptr)  # pylint: disable=unused-variable

            # Last in the host key blob is the CA signature.  It isn't
            # interesting to us, so we won't bother parsing any further.
            # The CA key has the modulus, however...
            ptr = 0

            # 'ssh-rsa', 'rsa-sha2-256', etc.
            ca_key_type_bytes, ca_key_type_len, ptr = KexDH.__get_bytes(ca_key, ptr)  # pylint: disable=unused-variable
            ca_key_type = ca_key_type_bytes.decode('ascii')
            self.out.d("Found CA type: [%s]" % ca_key_type)

            # ED25519 CA's don't explicitly include the modulus size in the public key, since its fixed at 32 in all cases.
            if ca_key_type == 'ssh-ed25519':
                ca_key_n_len = 32
            elif ca_key_type in ['ssh-mldsa44-ed25519', 'ssh-mldsa44-ed25519@openssh.com']:
                ca_key_n_len = 1312 + 32  # MLDSA has a fixed public key size of 1312 bytes.
            else:
                # CA's public key exponent.
                ca_key_e, ca_key_e_len, ptr = KexDH.__get_bytes(ca_key, ptr)  # pylint: disable=unused-variable

                # CA's modulus.  Bingo.
                ca_key_n, ca_key_n_len, ptr = KexDH.__get_bytes(ca_key, ptr)  # pylint: disable=unused-variable

                if ca_key_type.startswith("ecdsa-sha2-nistp") and ca_key_n_len > 0:
                    self.out.d("Found ecdsa-sha2-nistp* CA key type.")

                    # 0x04 signifies that this is an uncompressed public key (meaning that full X and Y values are provided in ca_key_n.
                    if ca_key_n[0] == 4:
                        ca_key_n_len = ca_key_n_len - 1  # Subtract the 0x04 byte.
                        ca_key_n_len = int(ca_key_n_len / 2)  # Divide by 2 since the modulus is the size of either the X or Y value.


        else:
            self.out.d("Certificate type %u found; this is not usually valid in the context of a host key!  Skipping it..." % cert_type)

        return ca_key_type, ca_key_n_len

    @staticmethod
    def __get_bytes(buf: bytes, ptr: int) -> Tuple[bytes, int, int]:
        undecoded_num_bytes = buf[ptr:ptr + 4]

        # If we didn't pull 4 bytes, this is an error.
        if len(undecoded_num_bytes) != 4:
            return b"", 0, ptr

        num_bytes = struct.unpack('>I', undecoded_num_bytes)[0]
        ptr += 4

        ret = buf[ptr:ptr + num_bytes]
        actual_num_bytes = len(ret)
        return ret, actual_num_bytes, ptr + actual_num_bytes

    # Converts a modulus length in bytes to its size in bits, after some
    # possible adjustments.
    @staticmethod
    def __adjust_key_size(size: int) -> int:
        size = size * 8
        # Actual keys are observed to be about 8 bits bigger than expected
        # (i.e.: 1024-bit keys have a 1032-bit modulus).  Check if this is
        # the case, and subtract 8 if so.  This simply improves readability
        # in the UI.
        if (size >> 3) % 2 != 0:
            size = size - 8
        return size

    def __parse_ssh_cert(
        self, hostkey: bytes, ptr: int, key_parser: Callable[..., int]
    ) -> int:
        """
        Parse a SSH certificate. Takes a key_parser function
        that deals with the actual public key, while the rest
        of the certificate structure is generic
        """
        # Skip over the nonce
        self.out.d("Certificate found, so skipping nonce")
        _, _, ptr = KexDH.__get_bytes(hostkey, ptr)

        ptr = key_parser(hostkey, ptr)

        self.__ca_key_type, self.__ca_n_len = self.__parse_ca_key(
            hostkey, self.__hostkey_type, ptr
        )
        self.out.d(
            "KexDH.__parse_ca_key(): CA key type: [%s]; CA key length: %u"
            % (self.__ca_key_type, self.__ca_n_len)
        )

        return ptr

    def __parse_ssh_rsa(self, hostkey: bytes, ptr: int) -> int:
        """
        Parse a ssh-rsa host key
        """
        # The public key exponent.
        hostkey_e, _, ptr = KexDH.__get_bytes(hostkey, ptr)
        self.__hostkey_e = int(binascii.hexlify(hostkey_e), 16)  # pylint: disable=unused-private-member

        # Here is the modulus size & actual modulus of the host key public key.
        hostkey_n, self.__hostkey_n_len, ptr = KexDH.__get_bytes(hostkey, ptr)
        self.__hostkey_n = int(binascii.hexlify(hostkey_n), 16)  # pylint: disable=unused-private-member

        return ptr

    def __parse_ssh_ed25519(self, hostkey: bytes, ptr: int) -> int:
        """
        Parse a ssh-ed25519 host key
        """
        # Skip over the actual public key
        _, _, ptr = KexDH.__get_bytes(hostkey, ptr)

        # ED25519 moduli are fixed at 32 bytes.
        self.out.d("%s has a fixed host key modulus of 32." % self.__hostkey_type)
        self.__hostkey_n_len = 32

        return ptr

    def __parse_ssh_ed448(self, hostkey: bytes, ptr: int) -> int:
        """
        Parse a ssh-ed448 host key
        """
        # Skip over the actual public key
        _, _, ptr = KexDH.__get_bytes(hostkey, ptr)

        self.out.d("%s has a fixed host key modulus of 57." % self.__hostkey_type)
        self.__hostkey_n_len = 57

        return ptr

    def __parse_ssh_mldsa44_ed25519(self, hostkey: bytes, ptr: int) -> int:
        """
        Parse a ssh-mldsa44-ed25519 host key
        """
        # Skip over the actual public key
        _, _, ptr = KexDH.__get_bytes(hostkey, ptr)
        self.out.d(f"{self.__hostkey_type} has a fixed host key size of 1371.")
        self.__hostkey_n_len = 1312 + 32

        return ptr

    def __parse_ssh_ecdsa_sha2_nistp(self, hostkey: bytes, ptr: int) -> int:
        """
        Parse a ecdsa-sha2-nistp key
        """
        # Get the curve name, this is mentioned in addition to the host key type
        _, _, ptr = KexDH.__get_bytes(hostkey, ptr)
        # Get the actual curve point
        key_n, key_n_len, ptr = KexDH.__get_bytes(hostkey, ptr)

        if key_n[0] == 0x04:
            # Uncompressed key, containing both X and y
            # Remove the marker byte and divide by 2
            self.__hostkey_n_len = (key_n_len - 1) // 2
        else:
            self.__hostkey_n_len = key_n_len

        return ptr

    # Returns the hostkey type.
    def get_hostkey_type(self) -> str:
        return self.__hostkey_type

    # Returns the size of the hostkey, in bits.
    def get_hostkey_size(self) -> int:
        return KexDH.__adjust_key_size(self.__hostkey_n_len)

    # Returns the CA type ('ssh-rsa', 'ssh-ed25519', etc).
    def get_ca_type(self) -> str:
        return self.__ca_key_type

    # Returns the size of the CA key, in bits.
    def get_ca_size(self) -> int:
        return KexDH.__adjust_key_size(self.__ca_n_len)

    # Returns the size of the DH modulus, in bits.
    def get_dh_modulus_size(self) -> int:
        # -2 to account for the '0b' prefix in the string.
        return len(bin(self.__p)) - 2


class KexGroup1(KexDH):  # pragma: nocover
    def __init__(self, out: 'OutputBuffer') -> None:
        # rfc2409: second oakley group
        p = int('ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74020bbea63b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f14374fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7edee386bfb5a899fa5ae9f24117c4b1fe649286651ece65381ffffffffffffffff', 16)
        super(KexGroup1, self).__init__(out, 'KexGroup1', 'sha1', 2, p)


class KexGroup14(KexDH):  # pragma: nocover
    def __init__(self, out: 'OutputBuffer', hash_alg: str) -> None:
        # rfc3526: 2048-bit modp group
        p = int('ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74020bbea63b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f14374fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7edee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf0598da48361c55d39a69163fa8fd24cf5f83655d23dca3ad961c62f356208552bb9ed529077096966d670c354e4abc9804f1746c08ca18217c32905e462e36ce3be39e772c180e86039b2783a2ec07a28fb5c55df06f4c52c9de2bcbf6955817183995497cea956ae515d2261898fa051015728e5a8aacaa68ffffffffffffffff', 16)
        super(KexGroup14, self).__init__(out, 'KexGroup14', hash_alg, 2, p)


class KexGroup14_SHA1(KexGroup14):
    def __init__(self, out: 'OutputBuffer') -> None:
        super(KexGroup14_SHA1, self).__init__(out, 'sha1')


class KexGroup14_SHA256(KexGroup14):
    def __init__(self, out: 'OutputBuffer') -> None:
        super(KexGroup14_SHA256, self).__init__(out, 'sha256')


class KexGroup16_SHA512(KexDH):
    def __init__(self, out: 'OutputBuffer') -> None:
        # rfc3526: 4096-bit modp group
        p = int('ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74020bbea63b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f14374fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7edee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf0598da48361c55d39a69163fa8fd24cf5f83655d23dca3ad961c62f356208552bb9ed529077096966d670c354e4abc9804f1746c08ca18217c32905e462e36ce3be39e772c180e86039b2783a2ec07a28fb5c55df06f4c52c9de2bcbf6955817183995497cea956ae515d2261898fa051015728e5a8aaac42dad33170d04507a33a85521abdf1cba64ecfb850458dbef0a8aea71575d060c7db3970f85a6e1e4c7abf5ae8cdb0933d71e8c94e04a25619dcee3d2261ad2ee6bf12ffa06d98a0864d87602733ec86a64521f2b18177b200cbbe117577a615d6c770988c0bad946e208e24fa074e5ab3143db5bfce0fd108e4b82d120a92108011a723c12a787e6d788719a10bdba5b2699c327186af4e23c1a946834b6150bda2583e9ca2ad44ce8dbbbc2db04de8ef92e8efc141fbecaa6287c59474e6bc05d99b2964fa090c3a2233ba186515be7ed1f612970cee2d7afb81bdd762170481cd0069127d5b05aa993b4ea988d8fddc186ffb7dc90a6c08f4df435c934063199ffffffffffffffff', 16)
        super(KexGroup16_SHA512, self).__init__(out, 'KexGroup16_SHA512', 'sha512', 2, p)


class KexGroup18_SHA512(KexDH):
    def __init__(self, out: 'OutputBuffer') -> None:
        # rfc3526: 8192-bit modp group
        p = int('ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74020bbea63b139b22514a08798e3404ddef9519b3cd3a431b302b0a6df25f14374fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7edee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf0598da48361c55d39a69163fa8fd24cf5f83655d23dca3ad961c62f356208552bb9ed529077096966d670c354e4abc9804f1746c08ca18217c32905e462e36ce3be39e772c180e86039b2783a2ec07a28fb5c55df06f4c52c9de2bcbf6955817183995497cea956ae515d2261898fa051015728e5a8aaac42dad33170d04507a33a85521abdf1cba64ecfb850458dbef0a8aea71575d060c7db3970f85a6e1e4c7abf5ae8cdb0933d71e8c94e04a25619dcee3d2261ad2ee6bf12ffa06d98a0864d87602733ec86a64521f2b18177b200cbbe117577a615d6c770988c0bad946e208e24fa074e5ab3143db5bfce0fd108e4b82d120a92108011a723c12a787e6d788719a10bdba5b2699c327186af4e23c1a946834b6150bda2583e9ca2ad44ce8dbbbc2db04de8ef92e8efc141fbecaa6287c59474e6bc05d99b2964fa090c3a2233ba186515be7ed1f612970cee2d7afb81bdd762170481cd0069127d5b05aa993b4ea988d8fddc186ffb7dc90a6c08f4df435c93402849236c3fab4d27c7026c1d4dcb2602646dec9751e763dba37bdf8ff9406ad9e530ee5db382f413001aeb06a53ed9027d831179727b0865a8918da3edbebcf9b14ed44ce6cbaced4bb1bdb7f1447e6cc254b332051512bd7af426fb8f401378cd2bf5983ca01c64b92ecf032ea15d1721d03f482d7ce6e74fef6d55e702f46980c82b5a84031900b1c9e59e7c97fbec7e8f323a97a7e36cc88be0f1d45b7ff585ac54bd407b22b4154aacc8f6d7ebf48e1d814cc5ed20f8037e0a79715eef29be32806a1d58bb7c5da76f550aa3d8a1fbff0eb19ccb1a313d55cda56c9ec2ef29632387fe8d76e3c0468043e8f663f4860ee12bf2d5b0b7474d6e694f91e6dbe115974a3926f12fee5e438777cb6a932df8cd8bec4d073b931ba3bc832b68d9dd300741fa7bf8afc47ed2576f6936ba424663aab639c5ae4f5683423b4742bf1c978238f16cbe39d652de3fdb8befc848ad922222e04a4037c0713eb57a81a23f0c73473fc646cea306b4bcbc8862f8385ddfa9d4b7fa2c087e879683303ed5bdd3a062b3cf5b3a278a66d2a13f83f44f82ddf310ee074ab6a364597e899a0255dc164f31cc50846851df9ab48195ded7ea1b1d510bd7ee74d73faf36bc31ecfa268359046f4eb879f924009438b481c6cd7889a002ed5ee382bc9190da6fc026e479558e4475677e9aa9e3050e2765694dfc81f56e880b96e7160c980dd98edd3dfffffffffffffffff', 16)
        super(KexGroup18_SHA512, self).__init__(out, 'KexGroup18_SHA512', 'sha512', 2, p)


class KexCurve25519_SHA256(KexDH):
    def __init__(self, out: 'OutputBuffer') -> None:
        super(KexCurve25519_SHA256, self).__init__(out, 'KexCurve25519_SHA256', 'sha256', 0, 0)

    # To start an ED25519 kex, we simply send a random 256-bit number as the
    # public key.
    def send_init(self, s: 'SSH_Socket', init_msg: int = Protocol.MSG_KEXDH_INIT) -> None:
        self.__ed25519_pubkey = os.urandom(32)
        s.write_byte(init_msg)
        s.write_string(self.__ed25519_pubkey)
        s.send_packet()


class KexNISTP256(KexDH):
    def __init__(self, out: 'OutputBuffer') -> None:
        super(KexNISTP256, self).__init__(out, 'KexNISTP256', 'sha256', 0, 0)

    # Because the server checks that the value sent here is valid (i.e.: it lies
    # on the curve, among other things), we would have to write a lot of code
    # or import an elliptic curve library in order to randomly generate a
    # valid elliptic point each time.  Hence, we will simply send a static
    # value, which is enough for us to extract the server's host key.
    def send_init(self, s: 'SSH_Socket', init_msg: int = Protocol.MSG_KEXDH_INIT) -> None:
        s.write_byte(init_msg)
        s.write_string(b'\x04\x0b\x60\x44\x9f\x8a\x11\x9e\xc7\x81\x0c\xa9\x98\xfc\xb7\x90\xaa\x6b\x26\x8c\x12\x4a\xc0\x09\xbb\xdf\xc4\x2c\x4c\x2c\x99\xb6\xe1\x71\xa0\xd4\xb3\x62\x47\x74\xb3\x39\x0c\xf2\x88\x4a\x84\x6b\x3b\x15\x77\xa5\x77\xd2\xa9\xc9\x94\xf9\xd5\x66\x19\xcd\x02\x34\xd1')
        s.send_packet()


class KexNISTP384(KexDH):
    def __init__(self, out: 'OutputBuffer') -> None:
        super(KexNISTP384, self).__init__(out, 'KexNISTP384', 'sha256', 0, 0)

    # See comment for KexNISTP256.send_init().
    def send_init(self, s: 'SSH_Socket', init_msg: int = Protocol.MSG_KEXDH_INIT) -> None:
        s.write_byte(init_msg)
        s.write_string(b'\x04\xe2\x9b\x84\xce\xa1\x39\x50\xfe\x1e\xa3\x18\x70\x1c\xe2\x7a\xe4\xb5\x6f\xdf\x93\x9f\xd4\xf4\x08\xcc\x9b\x02\x10\xa4\xca\x77\x9c\x2e\x51\x44\x1d\x50\x7a\x65\x4e\x7e\x2f\x10\x2d\x2d\x4a\x32\xc9\x8e\x18\x75\x90\x6c\x19\x10\xda\xcc\xa8\xe9\xf4\xc4\x3a\x53\x80\x35\xf4\x97\x9c\x04\x16\xf9\x5a\xdc\xcc\x05\x94\x29\xfa\xc4\xd6\x87\x4e\x13\x21\xdb\x3d\x12\xac\xbd\x20\x3b\x60\xff\xe6\x58\x42')
        s.send_packet()


class KexNISTP521(KexDH):
    def __init__(self, out: 'OutputBuffer') -> None:
        super(KexNISTP521, self).__init__(out, 'KexNISTP521', 'sha256', 0, 0)

    # See comment for KexNISTP256.send_init().
    def send_init(self, s: 'SSH_Socket', init_msg: int = Protocol.MSG_KEXDH_INIT) -> None:
        s.write_byte(init_msg)
        s.write_string(b'\x04\x01\x02\x90\x29\xe9\x8f\xa8\x04\xaf\x1c\x00\xf9\xc6\x29\xc0\x39\x74\x8e\xea\x47\x7e\x7c\xf7\x15\x6e\x43\x3b\x59\x13\x53\x43\xb0\xae\x0b\xe7\xe6\x7c\x55\x73\x52\xa5\x2a\xc1\x42\xde\xfc\xf4\x1f\x8b\x5a\x8d\xfa\xcd\x0a\x65\x77\xa8\xce\x68\xd2\xc6\x26\xb5\x3f\xee\x4b\x01\x7b\xd2\x96\x23\x69\x53\xc7\x01\xe1\x0d\x39\xe9\x87\x49\x3b\xc8\xec\xda\x0c\xf9\xca\xad\x89\x42\x36\x6f\x93\x78\x78\x31\x55\x51\x09\x51\xc0\x96\xd7\xea\x61\xbf\xc2\x44\x08\x80\x43\xed\xc6\xbb\xfb\x94\xbd\xf8\xdf\x2b\xd8\x0b\x2e\x29\x1b\x8c\xc4\x8a\x04\x2d\x3a')
        s.send_packet()


class KexSNTRUP761X25519(KexDH):
    def __init__(self, out: 'OutputBuffer') -> None:
        super(KexSNTRUP761X25519, self).__init__(out, 'KexSNTRUP761X25519', 'sha512', 0, 0)

    # Send a hard-coded key exchange init, since we don't have an implementation to generate the right values.
    def send_init(self, s: 'SSH_Socket', init_msg: int = Protocol.MSG_KEXDH_INIT) -> None:
        s.write_byte(init_msg)
        s.write_string(b'\x92i\xd2\x95\xc6/0$\r\xebG\x97.\xa8\xb7-\xe2\xdf X\x0fI\xdf\xd0\n\x06\xba\xcc6\xb2\xa4V\x16~d\xa5\xd7\xcd\x05\xed\x9f\xbc\xc1\xde\xfc\xe1\x8a\xef\xf2\x0b\xcc_\xe4)\xdc\x1e\x01\x90PF\x1fH\xcf\xd7\xb9\xe0 Q\x9b\xbd\x8d\'\x86w\xb2\r\x01h]\xde\x0f\x9fj\x84\x8a\xc1\x85Q\xd7\xc7\x14\xbb\x0f.\xe3:\xa8\xa6\xcdi\xd5\xdd\xb7=7~t\xcb\xd9\xc7j\xde\r6*,6\xedO2QJt\xfav\xfb\xcd\xce\n0\xc1\x08 \xebc\xe4\x8cXt\xd7\x9a\xfb\x07;\xa0\x99\xe6b\x12C\xbf8\xa2o\xac\x06\x81-\x91\x8e5-\xcd\xbe+\x99\x90\xac\xba\x1e\xc7?FG\xc0\xedOD\xc8\xd6\x165\xef\xa7\xbc\xda{\x9e\xf3\x86\x91\xd9\xfd\x12\xf7\x004\xebw\x8c1B\xe2E\x1f\xd5O\x14\xac\x9c\xc0<\x11\xb1\xf4\x952\x05\x01Y\x00\x9aW\xd6mxY\x01\xab\xe6\xcc\xc6\xacl\xf9\xdd\x88y$\xab\x82-\\AZ\xc6\x07k\xad&\xd0U\xe9D\xfe\xca\x85\x96\xed\xfd\x1d\xe2\xb6\xa2;\xeb\xd8\xaf\xf7\xa9\x87 ;E5\xa5\x97\x0b\xe1\xb8`\xddx\x8e\x9f\xc9~\rA-\xe0\xc4\xb0\x9a\x8f\x08\xd9*\nH\xf2\xb8\x9dD\x0f\x9d\xd9\x9e\xd2f\xb8"\xe8y>q]\xf9\xbfa\xd4\xe3Ox\\\x05\x90>p\x9c\xc4\xcbc&\nV\x1b\xda\x06\'\x81\xd7\x13K\xdd\xc1\xbe\x0b\xea\x15\x11\xcf\xfd\xde\xc5<\xed\xb4\xa8\x855\xe5\xc7/\x9d\xe6\x12]\xaa\x16\xcb\xc1\x18\x00\xbb\xcad\xa1\xd3\xc6MY!\x91\x078\x00\xd6\xcaT\xf3`\x01\xeb\xfa\xf8J\xab\xe7n\xcb\x02\xb5\x95&\x99k\xa9_5\xae|\xec\xe0\xcd\x95\xf9\xa7\xac\xb6\xf0\xecG\x1f\xd0\x88D\xbc \x93\xfcx\xfcU\xbb2\x17\x10\xcf}\x8a<\xfdi\xdc(\xb0Ma\xb8\x93<ttQ\x9c`FN\xf1\x03\xf3xO\xa5\x97?5\xd0\x0f\xe5\x0b\xab\xdals\xf2\xf1|\xd6\x9cf\xbe\xd0M\xa1\x1aA`!\r\x93\xe8\xd1g\xbf\x94+Hc\xbeL\xc0\x14\x16L\xfdC\x15\x8e\x01m-\xa1;\xa84\xfb*Bu\x08\x97\xe0\xe5d\x02BW\x80Y\x88D\x98\xf1\xa6R\xb8K\xa8\xecm\xe50\xf9\x1e\x1b\x05O\xfb\xbe\x85\xbds\xaf\xd49\xf7\xb4K\xc6\x14\xe8\nrMX\x13\xb9\x03\xd1\xc6[j\x9c\xaeo\xf9V\x12L\x083n\x8c\xb2>\xd1\x18\xcb\x9a\x08\xa6\x07\xaf\xdb|\xf4\xfb\xa3\x83\xfc$\xef\x8e\xd9\xd4\xc0\x8b-\xfeV\xa4@q\x16\xa62\x12\xbc\xfb\x14]L\n\x14]I\xdc8\x80q\xfa\xa3\xce\xdf\xfe\xc0FE$j\x1e\xa3e\x141A\xaeO\xa5g\x89\xc1\x90\'\x91\x01\xa1t\xc2`6p\x03\xc1J\xf3\xf5q\xc9\xae\x92P\xd9\xdc\n\xf6f\x97\xe7\xe6+\x9925\x16\x81\x1f\xe4\xba}z\xca\r\xf7)7\xcfc*\x83\xc6e\xeeHC#\xf46\xf1\xa8\xffK\x17\xbb\x1b\xef\x9aR\xb3z~|\xcb~(\x89\x85\xad\xd5\xd1\xf0\xc4\x16m\xaf\x17\xbf\x87o\xe3\xedU\x82\xf3\x8bNm\xb3=\x15\xaa\xd1}Qub\xac\xc8\xc6N\x85E\xad0O\xaf\x8d5\x02.K\x1e\xd3\xc9\xf8\xbb=Q\xc6\xadn\x86o\x16\xbfR\x1c!+J\x06\x9b\xaa0\xc7\xf7\x97\xb7\xf2\x03\xc7\xf6\x9eM\x87\t\x7f\xb4\xd1A\xd4\x1b\x02cP<A-\xe3\x16\n\x1aW7v\xa8\xfe{\xc90\x90\x11\x04V[\xc5\xbf\x8f\xe1\x88JA\x0e\x08\'\xf3\x7f\x99\xe3W\xda\xc6\xe3C\xdb\xc6\xce\xe2^2\x16ZDo2\xcb,:L#{,\xb5\xd4\xd4\xf4\xab\xdf!\x1dS\xd3\x06\xf2Yf7Cp\xe9\x0eIw\x94"kq\xe3\x94\x0e\xa8\xee*rH2u\xd2\xfaX\xd9\x8e\xf8\xcf\x8d;\x16\xb3Dvw\xd0\xeb\x0ftE\xc3\x03\x0c\xe3\x19\xc0\xe3\xfdc\xcb\xdf= \xe5*\xf3j\xd7f\x0e\x1d\x0b\xa5\xde\xf3#d\xb1\xf2\xbcw\x1eq\xec3\xbb\x12\x04\xe4&HP\xb1-b\x81H\xcc+\xd7u/o\x99\x03\x84\x9a:\xa3\x87\x95\xe7:J\xa9\xbe\x96F\xf4\xaa\xf4X\x88[\x8cV.MD\xa7y\xbb\xa1\x9f<W\xc4*\xe7\xf5\xcdK3\x022\xcd\x1e\x94\xce^\x81\x9f)\xd0\xd2b*\xe5C!(F\x1c\x96\xf5\xad\x06\xa9)\x17!+<#\x9cs\xd3\xa3/\x12TB\xe1\x02x\xceD\xfc\xa6,\xd4\x9a\x8c9\x9fB\x8c\xec\x1dTY;\x94\xd2\x99M\xff\xbc\xc1&\xa5\xda8\xad.]@IA\xf4\xf6\x1cM\x7f<\x13WW\xe5\xa2\xb8\xb5\x8c\xf7\x03\x18)\x01\xe8dt\x7fZ\xfb)\x8apXsH+ \xec\x90\xe5\xdd\xd3\xd6\x8b\x9a\x01\xa8\xf0\xfa\xed\xa1\xe4\xb5m=\x8bi\xda\x99,\x7f}K\x83\x01\x84\xcd]6h\x95\xd5\xa7\xbf\xacY|X\x94\xc7w\x15\xe1f[\xafp\xdf\xe8c\xe3\xe2\xba\x8c:K)')
        s.send_packet()


class KexMLKEM768X25519(KexDH):
    def __init__(self, out: 'OutputBuffer') -> None:
        super(KexMLKEM768X25519, self).__init__(out, 'KexMLKEM768X25519', 'sha256', 0, 0)

    # Send a hard-coded key exchange init, since we don't have an implementation to generate the right values.
    def send_init(self, s: 'SSH_Socket', init_msg: int = Protocol.MSG_KEXDH_INIT) -> None:
        s.write_byte(init_msg)
        s.write_string(b'\x11\xe6>R\x86`[E\xcf\x08\x16\x86\xdd\xac\xc0\x9d\xc4\x1e\xef\xe1s\xbeI\xb2@\xd2\x1a%4\x04\x88H\x90\xc6\xec\r\x8e\x93\xadD\xac"\x85\xb1\x99\x8fq:\xd8\xc6;\x84\xe7\xcdY9x\'\xa3\x9b\xb7\xec\x9f\xddJ\xbf\xd4\xf1\x1f\xe30:n\x12\x8c\xfd\xcc\xab\x02F\x1e"3\xaeO\xb90:\x12\xc4\xb5l9+\'\xadSi{\t\xb6>S\x81n\xd9\xc3\x81\xc3g\x895!\x00laB2H \t\xf5K\xa6\xd6w\x11\x9b\\\xd7\xe1\xa3W\xaa\xb5BH\xbd\xccPr\x17Y \xc5#\xab8\x13V\xffU\x88Ska\xa9\x8cH\xed:\xa8\xfeBN\x91\x8aC\x06A\xcf\xeeZL\xa8\x9a\x06\xb5\xa7\xcc\x1b\xebN\xf6\x87LQ\xbb\x88\'\xa5\xac\xa0\xf2hQZ\xc8E#\xcc\xed\x9ct\xac\x86\xb3\x97tu\xe3S\x1b\xbb\x1aw\x95\xf1/qro\xbf\x942\x81R\'\xaaDY\xc17\xbeRA4\xb9\xc4\x9c}\xe4A\xec\x080\x17\xd7\x0c\x81\xc1\xa07[\x9f\x8b\x10\x87\x9c\xf1\xb1\x03\xb9\x0b\xe8\xcc\x11D \x7f\x85\xa2`pf\x17_\x83\xb7\xf8\xb6\x90\xe4(7c\xcb\x8b\x13z\x13\xdc\xe9\x03\x8a\x80\xad\xd71\xbf\x11P\xc6s\xab\x1ee\xf7\xad^\xf3\xbdcZ\xbe\xb5R0\xab\xcb\x16\x14\xd3D\x8a6\x80\xe9\xdb\xcf\xbb\xe4\x9c\xce\x12\n@<\x12\xfd\x97{m\x95u\xf7\n\xc4\xe8lot\x18:6\xe7\xb9-\x88h\x17\xea@H\xe7g$g\xb9 \x8b\xba\xf2\xbc\x1bz\x92\x06\xcf\xcbXL\xfatTEL\x18\xd5\\n\xf7mc\x86Le\xc0\x7f\xde\x17H\x93\xac\xac\xb7ZZv&X\xdc\x13\x8d\x81\xb5\x17\r\xd0|\xff\x9c\x06v\x19\x17\xd7\xa7\xcb\xfa\x10O\x83\xf4>\xafq\xcf\xb4["Q\xc5O\x02y\xc5\xda\xa0\xa3^\xdb\xb9\xd1){e\x18oL\xd9\x0c9`T\xa2\x02S\xdfBB\xf9#c<3\xc7\xac*\x8c\xb3\x95\xc5\x9a\xe7-q\xd7\xadM\xa9\xc9\xee\xc8\x8f<B]\xac\xe2\xb71wEw\xbbw\n\xb1\r4\xe0\x15\x8b\xf3\x8a\x1c\x85k\x11\xb34\x18\x177W\x08K$\xe1\xad\xcc\xf9*\x81\x9a\x9d\xd8(\x80\xccLw\xa0:\x98\xa8y4 3O\xa8\xbb\xa6R\xd7\x9b\xf3\xebx%\xc4\xb3/\xe5\x1d\xa9\xa8\x18\xf02?q2\xce\xd0\x96\x85\x05\'=s\xec))WT]c\xce~)\n_EN\x80\xa4zP\xfb\xc3<\xe6\x86pY^Z\x13\x9a\xa9w\x0b\x89\xf1\xcbr\x04\x7f\xec3\xb0\xf7T~~\x94\xb4&\xfcfF@Yr\xdc(\r7\xc7vxf\x9d"R\xa8H\x9a\xb3c\xa9\x9b\xdc\xb8\xbc\x19^>@\x8d\x10enZ\xea\x9e\x0b\xa8>\xa4\xe7\xca\x03\xf2lH\x9a\x95jZ$T\xc60"\x95\xb95y=\xea\xf7\xb6\xc2\x97k\xdd\x0b\xb4\xe0tV \xeb\xbe\xb5\xd4\x97\xa5\xd3\x82\xe8\xf6\nd\x92\x11\xe7\xa0\xbf\t\xccw/:\x1f\x888\x86\x18\xa1\x16tDn\xbax\xcf\x97\xccU\xf1B\xb7\x84lm\x8e\x0c3,\x05\x8d\xc0\x94\xbfkl\x92\xbfFk\xaf6{\xe3\xb4?s\x06x\x1e\xf0sDGg\x1a\xe3\x08\xa6I\xb1\xbd\x91;\xb00r\xdf\xc7N\x87+}f\xc8\x04\x1cR|\xfa\xb3D)Vg\x90\x03V\x87\xab\xad` \x04\x0bD\xcb\x1ew\'U\xe1i\xa6\x1b+a\xf4\xb4\x8b\xaa\x83LVSX\x1a{\xc2\xf0\xbdW\xa7\x95~\x0c\x131\x0cO\x9a;\xcc\xad\xd8n*\xea\xa3\xef\x01\x84\xd8\xf9\xc7\xf9|j\xb2\t\xb6\xc1\xe7P(\xe8\xa9\xedU\xc1\xbe\x88J_c%\xcc\x18\xbf\xa6\x01T\xf1B\xa2\xd9\xc9R\x92\xd4d\x8c"Z0\xa6Z\x1b\x91K\x95"m?\x1b@L\xb4\x19\x85{x\xe7\x1aDC\xa5\xcf\x81\x19\x86+Y;m5\xab\xb9\x16+\xb2\xb1\x97\xf6C\x8a\xc5\x0c\xc2\x90#/4\xb2<\x99\x9b"k\xe1w\xa7U\xb14\x89\x9a@\xb8\xc1\t\xfa\x1a\xf6\xb5T\x0c\x89\xaa\x15\x1b\xcb\xf6h\x83\xea\xdbg\x05%\xa2\xdf)\x9f\x9d\x18\xc2\xec@\'\xb6\xb5\x16\x83\x0b\x86z\x02!uy5\x91y\x97w\xcb\x19\x7f7\xa4\xb0\xc7\x84zQ\x8a3\xb5\x8d|\x1a\xb8>\x8ar\x83\xb3\xb5\xf3\xba`@\xe0\x1f\xba\xa77\xcb!.\x7f\xca\x8f>\xea\xca\xca\xc3\x0fE\xa6!\xe9\xca\xa70\x19SG\xbcI\x12\xdc,\x8b\x93tMp\xb8\xbfR\x99\x1eb\x10\xb1\x96\x00\x87\x1a4?T\xbc:\x95\x15\x91TW+\x92V\x013j*\xa1\xbf=@\xa2?\x02,\x9e\xc3\x00\x94f\xa2\xb9\x84<\r\x96wX\xa8ff\x04\xc5\x1a\xa2\xc6\xe3c\x1f\x89\xd6j\xd0PG\x81\xfc\x9f3xSV.\xdd\x92\x8dJHW\xd3\xef\rSv\x18}\xacG\x01\xad\x82\x11\x1e.\x83\xde\xc2\xca\xa0\xc7\xf7O\x9c\x9be-\x9a8\xb7\x0f\x19\xc6\x10\\\xfc\xbaZ\x8a\x11\xf6%\x02\xbf\x8c\xa1\x87eOQ')
        s.send_packet()


class KexMLKEM768NISTP256(KexDH):
    def __init__(self, out: 'OutputBuffer') -> None:
        super(KexMLKEM768NISTP256, self).__init__(out, 'KexMLKEM768NISTP256', 'sha256', 0, 0)

    # Send a hard-coded key exchange init, since we don't have an implementation to generate the right values.
    def send_init(self, s: 'SSH_Socket', init_msg: int = Protocol.MSG_KEXDH_INIT) -> None:
        s.write_byte(init_msg)
        s.write_string(b'<\xe9}\xccgl\x82\x842\xa9\xec\x82T1\xcd\x02\x8c(\x17A/\xd9\xd1\x08*\xec>iJX\x10Ql]\x0bUW\xbabp\xcbp\x01q~7\xb7A\x88\xe9l\x85r\xc6}\xd5\x04w\xd6\xbf\xc5\x13M\xa0X5\x1bE\xb6\x18a\x88J\xc0\xc6\xd3\xdcn\'\xa2\x84Q\xea\x05\x99\xfa\xa7eu^\x04\xd3\x03x\x9cq\xf6\x87\x07\xdf\xc6\xc7\xf5;;J6%\x8d\x91\xbfT\xc5k\x9d H\x16|\xaf\xbb\x8aXs\x04qm\xb4\xbc(\x97\x99\x13\xb2\xb9\x92v\x9au<\x11m!HP*\xadgaQ\xf2Y\\\xff\xb6\x85i\x83i\x87\xe0\xbcdd\xa5\x1aT\xc7JT\xb7\x06\xcbs,I\xc8\xbf5\xaa\x886\n Z9\xf6\x059@xr1\x04zIkO\x1b\xb1-Zs\xb9\x1a\xc5\x8d\x17U\x02\xb1A&\xf9\x9a\x88H:=\xa2\xfbg\xady\x91\xd9\x171Jpp\xbeq\x8e\xe6\xe3\xaf\x15FL\xff\x10\\\xee7o\xa3\xab\x96\xc0\xd0D\x84\xd1R\xac\xe4\x06\xf3*^2k\x9c\xb64\xa7w\xa9\x888\x01\x0f\xb2\x19_\xbb\x11\x07Y\xb9\x01\x98\x18Gu\x14z\xf5\xc3:+c\\\xc3p23\x08\x94{IzL\x10\xa3>\xf79\xd1\xe3s\x00\xbaM\xe0\xcb?^tQ\xb60x\xbf\x8a\x18\xf0\x1c35%cC\xe8$(%\xa1\x1bE\x9c\'\x19\x14\x90\xe0L\x91\xa4\xcbgL\x10\xfaJ\x04\xd5\x8a\xa4\xe7\x91\x01}\x05\xa4@\x86Ah\x1c\xaa\xde\xa0\xbd\x17[?A\xb9\x89\x80\x0c\x10\xaaT\xcagFGQ\xb2\x80Nj0\xe5\x90\xceo\x14\x1a}\xe6\'\\\xe0\xc3jxE\xac\x08A\x83\xac;\xea\xd3\xcb7\xb0jn\x9a\xbbc\x16\x18\xa2\xfa\x90CU\xa9\xbf\xc1m\x05AI`Ya\x86zq\x0b\x9c\x80\xf2\x13\x87W:E\xbb\x99\xc3\x0b\x19\xbc\xac9\xa1\xfe\xd2u\xf1\x02L\x02\xf99\xefeIq\xccK\x88D\xaf>\x18Z\xbf|\x10Y\xf5\x1d\xae\xcbZ\xe2g\x9e\x07\xd1mM#\x8eWU\x9c\xb8\xcb:\xa9$\x91\xee\xe5\xb3[\xb7\xba*\x13\xa8\xe1\xf9;\x17\x95\x07\x96\xb8^\x0e\xb1O\x97y\\:96\xed6!\x03\\\x17\x9a\xa7\xb3\x8au)+B\xc6S\x89\xc5V+wv\x86q\x86\xaa\\M\x0b/\x84r\xa6iD\xc1\xd5G\x8c9\xe7\x0eR\xa3Q\x84\xfcU\xf6\x05\xa1}\x14!L\x15\x86f\xa9\xba\x05\x99=@\xc1\x19\xdd\x9b\x17\x00\n\x1c\x85@\xc0\xab!D\xc6\x11\x85x\xa1\xc5"\x826\x145\xa2\xd2J\x1e\xdc\x9a1\xc9\x84\x0b\xc5\xc2\xba\x12\xf1\x9c^F\x05\xfa\xd7,_\xf2Ex\x14\x1c`\x80\x90x\xb2\x07\xc2\xe8hz\xa4[`\x16\x1e\xda\xaaV\xcf\x0b3\x14\x074&\xf4poJ\xcf4\xb6^\xef\xe3\x92\xb2\x0cY\x88\x813f\x92w\x89HL\xc5\xca\xa8\xa6\x9b!K\x83LY\xd8iH\x97Iq\xd2\xa3l&-\xff\xb4~0\xe5\x04[\x19\x80\xf9Iel\x1ct8 \xcax\xf06\r\x182\x8c\x99"\x17\x80$\xd7\x12\xce9\x03h]G\xb3ov!n\x19\xcb1\x94]\x18+v\x8b\xc6\xb2)H\x02)TX^\xd1O\x8fp\xa1\xd9\xb5p|%\x86\xc1\x01\x1d\xcb\xb5,\xf7\x11\xab\xa2\xc3\xbf\xb6\xb6L0\n\x92\xc4\xb1\x9f\xc9j\xc1\x1dj\x89\x8e&sv\x87\x02\xa5\xd1n\xc1\xe18\xc6\xa2\xba\xb7\x01\xb7\xa3\x00\xc6\xb4P\x0b\xf6\x16$\xef\xa13\xe9\xfc,3\x97\x00}\xa2P\xc1\x98Op1\xc7I\xa0a\x82pP\x9f\xc8\xa1\xabU\xb2\x0e\xd1>\x8c\xd0\x08f\xfb<J\x90c\xed\xfc\x8aSL{_K\x0f\x04\xb6\xa4\xc9q\r^#\x1f\x13\xb6B\x05\xbb\x90c\x9b\x8c\x16{L]Rs\xd5\x86\x08%"\x16!\x8a\xc1O\x9c\x98\x9bGOTV\xc4\xecKo\x06\xc8\x91\x89k\x9e\x15S\x0c6\xc3\x85\x84V\x9dK`\x80\xf1\x98\xc1\xd8\xaa\x88\xa8\xea\xad\xbc\xf7\xa9\xa8\xec\x80\xaeI\xc5!\xd4O\x9b\x99RN"\xc2\xd0\xb5L?\xc3\x9a\xcc`8\x0f\x1c\x96\xab0N\xaf\xd3)\xb8F\xce\'\xc8\r\'\xac\xab\x85Za\xb1\xf7\xcb\'\xe6\xae\x0bF@\xc68dy\xc5\x83zL\xa4[\x05V\x0cx\x97E\x96xcV\xba\x13CE\xf6\\*\xadK\xb7@\x01bE1{\xb0p\x94%\xe10\xe2\xe7_\x0f\x90U\xa2\xf0 e\x90\x8e[\x16B\x81`.\x14\xf7\x82\x01\xb5\xaa\n\xd9\x8e:\xa7\xcd\xd9\x85\xc5}\x18\x87\xbbT\x95o\xe8\x1b\x87\xdci\xcc;\xaaS\x16n\xa0\xe3\x81\x8e\x08J\x12\xc4a\xc8<\x06\x14zG\xe7\t\x11(\xd4\xc6\x8a\xd4+F\xdam\xdb\x1d\xd4\x87g\x0f\xa2\xfe\xcd=\xf9\xb7\x96\xe5\x04\xe8E[\x992\xaaL\x940\x00@\xea\xd5e\r\xeb6\x04n\xb9\x07\x17\x1a\x9fY_X\xfa\x07\xc6@\x84B \x88\xda\xcc\xccn\xa54\x03g#4\x7f\xe9\xf6\xb4\xae1A\xacNw\xca\x98\xe0\xb5\xa8\x87\xd7\xce\x8f6J\x85z1i~\xd7\x98\xd0\x9d`\xa2\\\xb3Q\r\xe5')
        s.send_packet()


class KexGroupExchange(KexDH):
    def __init__(self, out: 'OutputBuffer', classname: str, hash_alg: str) -> None:
        super(KexGroupExchange, self).__init__(out, classname, hash_alg, 0, 0)

    def send_init(self, s: 'SSH_Socket', init_msg: int = Protocol.MSG_KEXDH_GEX_REQUEST) -> None:
        self.send_init_gex(s)

    # The group exchange starts with sending a message to the server with
    # the minimum, maximum, and preferred number of bits are for the DH group.
    # The server responds with a generator and prime modulus that matches that,
    # then the handshake continues on like a normal DH handshake (except the
    # SSH message types differ).
    def send_init_gex(self, s: 'SSH_Socket', minbits: int = 1024, prefbits: int = 2048, maxbits: int = 8192) -> None:

        # Send the initial group exchange request.  Tell the server what range
        # of modulus sizes we will accept, along with our preference.
        s.write_byte(Protocol.MSG_KEXDH_GEX_REQUEST)
        s.write_int(minbits)
        s.write_int(prefbits)
        s.write_int(maxbits)
        s.send_packet()

        packet_type, payload = s.read_packet()
        if packet_type not in [Protocol.MSG_KEXDH_GEX_GROUP, Protocol.MSG_DEBUG]:
            raise KexDHException('Expected MSG_KEXDH_GEX_REPLY (%d), but got %d instead.' % (Protocol.MSG_KEXDH_GEX_REPLY, packet_type))

        # Skip any & all MSG_DEBUG messages.
        while packet_type == Protocol.MSG_DEBUG:
            packet_type, payload = s.read_packet()

        try:
            # Parse the modulus (p) and generator (g) values from the server.
            ptr = 0
            p_len = struct.unpack('>I', payload[ptr:ptr + 4])[0]
            ptr += 4

            p = int(binascii.hexlify(payload[ptr:ptr + p_len]), 16)
            ptr += p_len

            g_len = struct.unpack('>I', payload[ptr:ptr + 4])[0]
            ptr += 4

            g = int(binascii.hexlify(payload[ptr:ptr + g_len]), 16)
            ptr += g_len
        except struct.error:
            raise KexDHException("Error while parsing modulus and generator during GEX init: %s" % str(traceback.format_exc())) from None

        # Now that we got the generator and modulus, perform the DH exchange
        # like usual.
        super(KexGroupExchange, self).set_params(g, p)
        super(KexGroupExchange, self).send_init(s, Protocol.MSG_KEXDH_GEX_INIT)


class KexGroupExchange_SHA1(KexGroupExchange):
    def __init__(self, out: 'OutputBuffer') -> None:
        super(KexGroupExchange_SHA1, self).__init__(out, 'KexGroupExchange_SHA1', 'sha1')


class KexGroupExchange_SHA256(KexGroupExchange):
    def __init__(self, out: 'OutputBuffer') -> None:
        super(KexGroupExchange_SHA256, self).__init__(out, 'KexGroupExchange_SHA256', 'sha256')
