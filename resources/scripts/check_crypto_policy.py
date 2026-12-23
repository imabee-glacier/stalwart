#!/usr/bin/env python3
"""Fail closed when cryptographic, Zenoh, LZ4, or RustSec audit invariants regress."""
# SPDX-License-Identifier: AGPL-3.0-only
import json
from pathlib import Path
import subprocess
import tomllib

ROOT = Path(__file__).resolve().parents[2]
CRATES_IO = 'registry+https://github.com/rust-lang/crates.io-index'


def parse_semver_tuple(version: str):
    core = version.split('-', 1)[0].split('+', 1)[0]
    parts = [int(p) for p in core.split('.')]
    while len(parts) < 3:
        parts.append(0)
    is_prerelease = '-' in version
    return (tuple(parts[:3]), 0 if is_prerelease else 1)


def validate_audit_config(audit_toml_path: Path = ROOT / '.cargo/audit.toml'):
    if not audit_toml_path.exists():
        return
    cfg = tomllib.loads(audit_toml_path.read_text())
    ignored = cfg.get('advisories', {}).get('ignore', [])
    if ignored:
        raise ValueError(f'Unexpected ignored RustSec advisories in .cargo/audit.toml: {ignored}')


def validate(metadata, audit_toml_path: Path = ROOT / '.cargo/audit.toml'):
    validate_audit_config(audit_toml_path)
    packages = {p['id']: p for p in metadata['packages']}
    nodes = metadata['resolve']['nodes']
    for node in nodes:
        package = packages[node['id']]
        name = package['name']
        version = package['version']
        features = set(node['features'])

        if name in {'rsa', 'mail-auth', 'jsonwebtoken', 'aws-lc-rs'} and package.get('source') != CRATES_IO:
            raise ValueError(f'Reviewed cryptographic crate {name} source changed; review required')

        if name == 'rsa':
            # RUSTSEC-2023-0071 (Marvin) is patched in rsa >= 0.10.0 (non-prerelease).
            if parse_semver_tuple(version) < ((0, 10, 0), 1):
                raise ValueError(f'Vulnerable rsa {version} (< 0.10.0) detected; review required')
        elif name == 'mail-auth':
            if 'aws-lc-rs' not in features or 'rust-crypto' in features:
                raise ValueError('Mail signing backend must use aws-lc-rs without rust-crypto')
        elif name == 'jsonwebtoken':
            if 'aws_lc_rs' not in features or 'rust_crypto' in features:
                raise ValueError('JWT signing backend must use aws_lc_rs without rust_crypto')
        elif name in ('zenoh', 'zenoh-transport'):
            if features & {'auth_pubkey', 'transport_multilink'}:
                raise ValueError('Legacy Zenoh RSA exchange must remain disabled')
        elif name == 'lz4_flex':
            # RUSTSEC-2026-0041 affects lz4_flex < 0.14.0; pin to >= 0.14.2.
            if parse_semver_tuple(version) < ((0, 14, 2), 1):
                raise ValueError(f'Outdated or vulnerable lz4_flex {version} (< 0.14.2) detected')


if __name__ == '__main__':
    metadata = json.loads(subprocess.check_output(
        ['cargo', 'metadata', '--locked', '--all-features', '--format-version', '1'], cwd=ROOT))
    validate(metadata)
    print('PASS: patched RSA >= 0.10.0, AWS-LC backends, disabled Zenoh RSA, patched LZ4 >= 0.14.2, and 0 ignored advisories')
