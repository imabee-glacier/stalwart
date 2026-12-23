# SPDX-License-Identifier: AGPL-3.0-only
import importlib.util
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location(
    'crypto_policy', Path(__file__).resolve().parents[1] / 'check_crypto_policy.py')
policy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(policy)


class CryptoPolicyTests(unittest.TestCase):
    def metadata(self, rsa_version='0.10.0', lz4_version='0.14.2'):
        return {
            'packages': [
                {'id': 'rsa', 'name': 'rsa', 'version': rsa_version,
                 'source': 'registry+https://github.com/rust-lang/crates.io-index'},
                {'id': 'lz4', 'name': 'lz4_flex', 'version': lz4_version,
                 'source': 'registry+https://github.com/rust-lang/crates.io-index'},
                {'id': 'mail-auth', 'name': 'mail-auth', 'version': '0.17.3',
                 'source': 'registry+https://github.com/rust-lang/crates.io-index'},
                {'id': 'jwt', 'name': 'jsonwebtoken', 'version': '12.0.0',
                 'source': 'registry+https://github.com/rust-lang/crates.io-index'},
            ],
            'resolve': {'nodes': [
                {'id': 'rsa', 'features': [], 'dependencies': []},
                {'id': 'lz4', 'features': [], 'dependencies': []},
                {'id': 'mail-auth', 'features': ['aws-lc-rs'], 'dependencies': ['rsa']},
                {'id': 'jwt', 'features': ['aws_lc_rs'], 'dependencies': []},
            ]},
        }

    def test_patched_rsa_and_lz4_pass(self):
        policy.validate(self.metadata())

    def test_unpatched_or_prerelease_rsa_is_rejected(self):
        for bad in ['0.9.10', '0.10.0-rc.19']:
            with self.assertRaises(ValueError):
                policy.validate(self.metadata(rsa_version=bad))

    def test_vulnerable_lz4_is_rejected(self):
        for bad in ['0.10.0', '0.14.0']:
            with self.assertRaises(ValueError):
                policy.validate(self.metadata(lz4_version=bad))

    def test_changed_crypto_source_is_rejected(self):
        metadata = self.metadata()
        metadata['packages'][0]['source'] = None
        with self.assertRaises(ValueError):
            policy.validate(metadata)

    def test_legacy_network_rsa_features_are_rejected(self):
        for feature in ['auth_pubkey', 'transport_multilink']:
            metadata = self.metadata()
            metadata['packages'].append({'id': 'zenoh', 'name': 'zenoh-transport', 'version': '1.10.2'})
            metadata['resolve']['nodes'].append({'id': 'zenoh', 'features': [feature], 'dependencies': []})
            with self.assertRaises(ValueError):
                policy.validate(metadata)

    def test_ignored_advisories_in_audit_toml_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / 'audit.toml'
            p.write_text('[advisories]\nignore = ["RUSTSEC-2023-0071"]\n')
            with self.assertRaises(ValueError):
                policy.validate(self.metadata(), audit_toml_path=p)
