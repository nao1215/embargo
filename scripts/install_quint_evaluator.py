"""Place Quint's pinned Rust evaluator and Apalache where the Quint CLI looks.

The CLI otherwise asks the unauthenticated GitHub releases API for the
evaluator, which shared CI runners hit the rate limit on, and it unpacks
Apalache with the npm tar package, which tests/models overrides to a major
version Quint cannot drive. Release download URLs are not API calls, and both
archive digests are fixed here.
"""
import hashlib
import os
from pathlib import Path
import shutil
import sys
import tarfile
import tempfile
import urllib.request

VERSION = 'v0.8.0'
ASSET = 'quint_evaluator-x86_64-unknown-linux-gnu.tar.gz'
URL = 'https://github.com/quint-co/quint/releases/download/evaluator%2F' + VERSION + '/' + ASSET
DIGEST = '774020b648a887f511d040fd564a8223c62a996b80f8dc50ea24d8630235be51'
APALACHE_VERSION = '0.62.4'
APALACHE_URL = 'https://github.com/apalache-mc/apalache/releases/download/v' + APALACHE_VERSION + '/apalache.tgz'
APALACHE_DIGEST = '8ac8488422c30d552735bae11b92a2d014d8e02e8608702acc08f9a2d8a9abb2'


QUINT_SOURCE = Path(__file__).resolve().parent.parent / 'tests/models/node_modules/@informalsystems/quint/dist/src'
MANAGER = QUINT_SOURCE / 'rust/binaryManager.js'
APALACHE_SOURCE = QUINT_SOURCE / 'apalache.js'


def check_version(manager=MANAGER):
    # A Quint bump can move the evaluator version; fail instead of letting the
    # CLI fall back to the rate-limited API.
    wanted = "QUINT_EVALUATOR_VERSION = '" + VERSION + "'"
    if wanted not in manager.read_text(encoding='utf-8'):
        raise ValueError('Quint expects another evaluator; update VERSION and DIGEST in ' + Path(__file__).name)


def check_apalache_version(source=APALACHE_SOURCE):
    wanted = "DEFAULT_APALACHE_VERSION_TAG = '" + APALACHE_VERSION + "'"
    if wanted not in source.read_text(encoding='utf-8'):
        raise ValueError('Quint expects another Apalache; update APALACHE_VERSION and APALACHE_DIGEST in ' + Path(__file__).name)


def install_apalache(home):
    target = home / ('apalache-dist-' + APALACHE_VERSION)
    executable = target / 'apalache' / 'bin' / 'apalache-mc'
    if executable.exists():
        return executable
    home.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=home) as scratch:
        archive = Path(scratch) / 'apalache.tgz'
        urllib.request.urlretrieve(APALACHE_URL, archive)
        with archive.open('rb') as stream:
            if hashlib.file_digest(stream, 'sha256').hexdigest() != APALACHE_DIGEST:
                raise ValueError('download checksum mismatch: apalache.tgz')
        unpacked = Path(scratch) / 'dist'
        with tarfile.open(archive) as bundle:
            bundle.extractall(unpacked, filter='data')
        if target.exists():
            shutil.rmtree(target)
        unpacked.rename(target)
    executable.chmod(0o755)
    return executable


def install(home):
    target = home / ('rust-evaluator-' + VERSION)
    executable = target / 'quint_evaluator'
    if executable.exists():
        return executable
    target.mkdir(parents=True, exist_ok=True)
    archive = target / ASSET
    if not archive.exists():
        urllib.request.urlretrieve(URL, archive)
    with archive.open('rb') as stream:
        if hashlib.file_digest(stream, 'sha256').hexdigest() != DIGEST:
            archive.unlink()
            raise ValueError('download checksum mismatch: ' + ASSET)
    with tarfile.open(archive) as bundle:
        member = bundle.getmember('quint_evaluator')
        bundle.extract(member, target, filter='data')
    executable.chmod(0o755)
    archive.unlink()
    return executable


def main():
    home = Path(sys.argv[1] if len(sys.argv) > 1 else os.environ.get('QUINT_HOME', Path.home() / '.quint'))
    check_version()
    check_apalache_version()
    print(install(home.resolve()))
    print(install_apalache(home.resolve()))


if __name__ == '__main__':
    main()
