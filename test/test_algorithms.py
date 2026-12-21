"""
   The MIT License (MIT)

   Copyright (C) 2026 Joe Testa (jtesta@positronsecurity.com)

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
from typing import Dict, List

from ssh_audit.algorithms import Algorithms
from ssh_audit.outputbuffer import OutputBuffer
from ssh_audit.product import Product
from ssh_audit.software import Software
from ssh_audit.ssh2_kex import SSH2_Kex
from ssh_audit.ssh2_kexparty import SSH2_KexParty


# The post-quantum hybrid host key that OpenSSH 10.4 introduced as
# ssh-mldsa44-ed25519@openssh.com, then renamed to ssh-mldsa44-ed25519
# (removing the @openssh.com name) in OpenSSH 10.6.
MLDSA_HYBRID_WITH_VENDOR_TAG = 'ssh-mldsa44-ed25519@openssh.com'
MLDSA_HYBRID = 'ssh-mldsa44-ed25519'


def _make_kex(key_algs: List[str], enc_algs: List[str], kex_algs: List[str]) -> SSH2_Kex:
    '''Creates a synthetic SSH2_Kex object using the given host key, encryption, and key exchange algorithm lists.'''
    out = OutputBuffer()
    mac = ['hmac-sha2-256-etm@openssh.com']
    compression = ['none']
    languages = ['']
    party = SSH2_KexParty(enc_algs, mac, compression, languages)
    return SSH2_Kex(out, b'\x00' * 16, kex_algs, key_algs, party, party, False)


def _get_recommendations(openssh_version: str, kex: SSH2_Kex, for_server: bool = True) -> Dict[int, Dict[str, Dict[str, Dict[str, int]]]]:
    software = Software(None, Product.OpenSSH, openssh_version, None, None)
    _, recs = Algorithms(kex).get_recommendations(software, for_server=for_server)
    return recs


def _adds(recs: Dict[int, Dict[str, Dict[str, Dict[str, int]]]], alg_type: str) -> Dict[str, int]:
    return recs.get(2, {}).get(alg_type, {}).get('add', {})


def _dels(recs: Dict[int, Dict[str, Dict[str, Dict[str, int]]]], alg_type: str) -> Dict[str, int]:
    return recs.get(2, {}).get(alg_type, {}).get('del', {})


def test_mldsa_hybrid_with_vendor_tag_recommended_before_removal_version() -> None:
    # OpenSSH 10.4 and 10.5 support ssh-mldsa44-ed25519@openssh.com, so targets
    # that don't offer it should still be told to add it.
    for version in ['10.4', '10.5']:
        kex = _make_kex(['ssh-ed25519'], ['aes256-ctr'], ['curve25519-sha256'])
        key_adds = _adds(_get_recommendations(version, kex), 'key')
        assert MLDSA_HYBRID_WITH_VENDOR_TAG in key_adds
        assert MLDSA_HYBRID not in key_adds


def test_mldsa_hybrid_with_vendor_tag_not_recommended_at_or_after_removal_version() -> None:
    # OpenSSH 10.6 removed ssh-mldsa44-ed25519@openssh.com in favor of
    # ssh-mldsa44-ed25519, so targets running 10.6+ must not be told to add
    # the removed name.
    for version in ['10.6', '10.7']:
        kex = _make_kex(['ssh-ed25519'], ['aes256-ctr'], ['curve25519-sha256'])

        recs = _get_recommendations(version, kex)
        assert MLDSA_HYBRID_WITH_VENDOR_TAG not in _adds(recs, 'key')
        assert MLDSA_HYBRID in _adds(recs, 'key')

        # The same must hold when auditing clients.
        recs = _get_recommendations(version, kex, for_server=False)
        assert MLDSA_HYBRID_WITH_VENDOR_TAG not in _adds(recs, 'key')
        assert MLDSA_HYBRID in _adds(recs, 'key')


def test_single_version_slot_add_recommendations_unchanged() -> None:
    # Algorithms whose database entries have a single version slot (i.e., no
    # removal version) must still be recommended as additions.
    kex = _make_kex([], [], [])
    recs = _get_recommendations('10.6', kex)
    assert 'aes256-ctr' in _adds(recs, 'enc')
    assert 'sntrup761x25519-sha512@openssh.com' in _adds(recs, 'kex')
    assert 'mlkem768x25519-sha256' in _adds(recs, 'kex')

    # Algorithms with warnings in their database entries are never recommended
    # as additions (warnings count as faults), which is unchanged behavior.
    assert 'ssh-ed25519' not in _adds(recs, 'key')


def test_del_recommendations_unchanged_for_removed_algorithms() -> None:
    # Algorithms with faults that were removed in the target's version must
    # still be flagged for deletion when the target offers them anyway.
    kex = _make_kex(['ssh-rsa'], ['arcfour'], ['diffie-hellman-group1-sha1'])
    recs = _get_recommendations('10.6', kex)
    assert 'ssh-rsa' in _dels(recs, 'key')
    assert 'arcfour' in _dels(recs, 'enc')
    assert 'diffie-hellman-group1-sha1' in _dels(recs, 'kex')
