"""A cached evaluator must not hide an incompatible npm update."""
from pathlib import Path
from unittest.mock import patch
import hashlib
import os
import shutil
import sys
import tarfile
import tempfile
import unittest
import install_quint_evaluator as evaluator


class EvaluatorTests(unittest.TestCase):
    def test_changed_expected_version_fails_before_cached_install(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            manager = home/'binaryManager.js'
            manager.write_text("const QUINT_EVALUATOR_VERSION = 'v999.0.0';")
            target = home/('rust-evaluator-'+evaluator.VERSION)
            target.mkdir()
            (target/'quint_evaluator').write_text('stale binary')
            with self.assertRaisesRegex(ValueError, 'update VERSION and DIGEST'):
                evaluator.check_version(manager)
            with patch.object(evaluator.check_version, "__defaults__", (manager,)), \
                    patch.object(sys, "argv", ["install_quint_evaluator.py", directory]), \
                    patch.object(evaluator, "install") as install, \
                    self.assertRaisesRegex(ValueError, "update VERSION and DIGEST"):
                evaluator.main()
            install.assert_not_called()

    def test_pinned_version_is_accepted(self):
        with tempfile.TemporaryDirectory() as directory:
            manager = Path(directory)/'binaryManager.js'
            manager.write_text("const QUINT_EVALUATOR_VERSION = '"+evaluator.VERSION+"';")
            evaluator.check_version(manager)

    def test_installer_check_is_required_after_npm_ci(self):
        # Resolve from the installed script, not from node_modules being present.
        workflow = Path(evaluator.__file__).resolve().parents[1]/'.github/workflows/verification.yml'
        text = workflow.read_text()
        self.assertLess(text.index('npm ci --prefix tests/models'),text.index('python3 scripts/install_quint_evaluator.py'))
        self.assertLess(text.index('python3 scripts/install_quint_evaluator.py'),text.index('python3 scripts/quint_models.py'))

    def test_changed_apalache_version_fails(self):
        # Quint unpacks Apalache with the tar package the npm overrides move to
        # an incompatible major, so it must find the pinned distribution.
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory)/'apalache.js'
            source.write_text("exports.DEFAULT_APALACHE_VERSION_TAG = '9.9.9';")
            with self.assertRaisesRegex(ValueError, 'update APALACHE_VERSION and APALACHE_DIGEST'):
                evaluator.check_apalache_version(source)
            source.write_text("exports.DEFAULT_APALACHE_VERSION_TAG = '"+evaluator.APALACHE_VERSION+"';")
            evaluator.check_apalache_version(source)

    def test_apalache_is_placed_where_quint_looks(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            bundle = home/'bundle'
            (bundle/'apalache/bin').mkdir(parents=True)
            (bundle/'apalache/bin/apalache-mc').write_text('#!/bin/sh\n')
            archive = home/'apalache.tgz'
            with tarfile.open(archive, 'w:gz') as output:
                output.add(bundle/'apalache', 'apalache')
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            fetch = lambda url, target: shutil.copy(archive, target)
            with patch.object(evaluator, 'APALACHE_DIGEST', digest), \
                    patch.object(evaluator.urllib.request, 'urlretrieve', fetch):
                binary = evaluator.install_apalache(home)
            self.assertEqual(binary, home/('apalache-dist-'+evaluator.APALACHE_VERSION)/'apalache/bin/apalache-mc')
            self.assertTrue(os.access(binary, os.X_OK))
            self.assertEqual(list(binary.parents[2].iterdir()), [binary.parents[1]])
            with patch.object(evaluator.urllib.request, 'urlretrieve') as again:
                self.assertEqual(evaluator.install_apalache(home), binary)
            again.assert_not_called()

    def test_apalache_digest_mismatch_installs_nothing(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            fetch = lambda url, target: Path(target).write_bytes(b'not the release')
            with patch.object(evaluator.urllib.request, 'urlretrieve', fetch), \
                    self.assertRaisesRegex(ValueError, 'checksum mismatch: apalache.tgz'):
                evaluator.install_apalache(home)
            self.assertEqual(list(home.iterdir()), [])
