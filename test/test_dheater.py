import struct
import pytest

from ssh_audit.auditconf import AuditConf
from ssh_audit.dheat import DHEat
from ssh_audit.outputbuffer import OutputBuffer
from ssh_audit.ssh2_kex import SSH2_Kex
from ssh_audit.ssh2_kexdb import SSH2_KexDB
from ssh_audit.ssh2_kexparty import SSH2_KexParty


# pylint: disable=attribute-defined-outside-init
class TestDHEat:

    @pytest.fixture(autouse=True)
    def init(self):
        self.SSH2_KexDB = SSH2_KexDB
        self.DHEat = DHEat

    @staticmethod
    def _make_dheat(dheat_opt=None):
        out = OutputBuffer()
        aconf = AuditConf("127.0.0.1", 22)
        aconf.colors = False
        if dheat_opt is not None:
            aconf.dheat = dheat_opt
        party = SSH2_KexParty(["chacha20-poly1305@openssh.com"], ["hmac-sha2-256-etm@openssh.com"], ["none"], [])
        kex = SSH2_Kex(out, b"\x00" * 16, ["sntrup761x25519-sha512", "mlkem768x25519-sha256"], ["ssh-ed25519"], party, party, False, 0)
        return DHEat(out, aconf, None, kex)

    @staticmethod
    def _extract_kexinit_e(packet):
        packet_len, pad_len = struct.unpack("!LB", packet[:5])
        assert len(packet) == 4 + packet_len
        payload = packet[5:4 + packet_len - pad_len]
        msg_code = payload[0]
        (e_len,) = struct.unpack("!L", payload[1:5])
        e = payload[5:]
        assert len(e) == e_len
        return msg_code, e

    def test_kex_definition_completeness(self):
        alg_db = self.SSH2_KexDB.get_db()
        kex_db = alg_db['kex']

        # Get all Diffie-Hellman algorithms defined in our database.
        dh_algs = []
        for kex in kex_db:
            if kex.startswith('diffie-hellman-'):
                dh_algs.append(kex)

        # Ensure that each DH algorithm in our database is in either DHEat's alg_priority or gex_algs list.  Also ensure that all non-group exchange algorithms are accounted for in the alg_modulus_sizes dictionary.
        for dh_alg in dh_algs:
            assert (dh_alg in self.DHEat.alg_priority) or (dh_alg in self.DHEat.gex_algs)

            if dh_alg.find("group-exchange") == -1:
                assert dh_alg in self.DHEat.alg_modulus_sizes

        for alg in self.DHEat.alg_priority:
            assert alg in self.DHEat.alg_modulus_sizes

    def test_pq_kex_definitions(self):
        pq_algs = [
            "sntrup761x25519-sha512",
            "sntrup761x25519-sha512@openssh.com",
            "mlkem768x25519-sha256",
        ]
        for pq_alg in pq_algs:
            assert pq_alg in self.DHEat.alg_priority
            assert pq_alg in self.DHEat.alg_modulus_sizes
            assert pq_alg in self.DHEat.tested_algs
            assert pq_alg in self.DHEat.COMPLEX_PQ_ALGS

    def test_sntrup761_kexinit_packet(self):
        for alg in ("sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"):
            dheat = self._make_dheat()
            dheat.e_rand_len = int(self.DHEat.alg_modulus_sizes[alg] / 8) - 1
            pkt = dheat.make_dh_kexinit(alg)
            msg_code, e = self._extract_kexinit_e(pkt)
            assert msg_code == 30
            assert len(e) == 1190  # 1,158-byte sntrup761 public key + 32-byte X25519 public key.

    def test_mlkem768_kexinit_packet(self):
        dheat = self._make_dheat()
        dheat.e_rand_len = int(self.DHEat.alg_modulus_sizes["mlkem768x25519-sha256"] / 8) - 1
        pkt = dheat.make_dh_kexinit("mlkem768x25519-sha256")
        msg_code, e = self._extract_kexinit_e(pkt)
        assert msg_code == 30
        assert len(e) == 1216  # 1,184-byte ML-KEM-768 encapsulation key + 32-byte X25519 public key.

        # Verify FIPS 203 Section 7.2 encapsulation key modulus check (all 768 12-bit coefficients < 3329).
        for i in range(0, 1152, 3):
            b0, b1, b2 = e[i], e[i + 1], e[i + 2]
            d0 = b0 + 256 * (b1 & 0x0f)
            d1 = (b1 >> 4) + 16 * b2
            assert 0 <= d0 < 3329
            assert 0 <= d1 < 3329

    def test_mlkem768_custom_e_length(self):
        dheat = self._make_dheat("4:mlkem768x25519-sha256:4")
        assert dheat.user_set_e_len is True
        pkt = dheat.make_dh_kexinit("mlkem768x25519-sha256")
        msg_code, e = self._extract_kexinit_e(pkt)
        assert msg_code == 30
        assert len(e) == 6
