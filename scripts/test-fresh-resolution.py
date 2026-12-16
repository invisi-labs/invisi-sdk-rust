#!/usr/bin/env python3
"""Resolve a standalone Protocol consumer without the workspace Cargo.lock."""
import json
import subprocess
import tempfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory(prefix='invisi-fresh-resolution-') as temporary:
    consumer = Path(temporary)
    (consumer / 'src').mkdir()
    (consumer / 'src/lib.rs').write_text('')
    (consumer / 'Cargo.toml').write_text(
        '[package]\nname="fresh-resolution-check"\nversion="0.1.0"\nedition="2021"\n'
        '[dependencies]\ninvisi-sdk-protocol={path='
        + json.dumps(str(ROOT / 'crates/invisi-sdk-protocol')) + '}\n'
    )
    subprocess.run(['cargo', 'generate-lockfile', '--offline'], cwd=consumer, check=True)
    packages = tomllib.loads((consumer / 'Cargo.lock').read_text())['package']
    versions = {package['version'] for package in packages if package['name'] == 'syn-solidity'}
    assert versions == {'1.7.3'}, f'Incompatible Alloy Solidity AST dependency: {versions}'
    print('Fresh consumer resolves the compatible Alloy Solidity AST dependency')
