#!/usr/bin/env python3
"""Create an anonymous source archive without local credentials or Git history."""

import gzip
import hashlib
import io
import re
import tarfile
from pathlib import Path

root = Path(__file__).resolve().parents[1]
# Only source inputs and public documentation belong in the review archive.
patterns = [
    'README.md', 'go.mod', 'go.sum', 'main.go', '.gitignore', '.env.testnet.example',
    'crypto/**/*.go', 'cmd/**/*.go', 'compile/compile.sh', 'compile/package.json',
    'compile/package-lock.json', 'compile/contract/*/*.sol', 'scripts/*.py',
    'experiments/geth/README.md', 'experiments/geth/genesis-glamsterdam.json',
    'experiments/opstack/README.md', 'experiments/opstack/network_params.yaml',
    'experiments/opstack/prepare.go', 'images/dex_acp.png', 'images/dex_overview.png',
]
files = []
for pattern in patterns:
    matches = list(root.glob(pattern))
    if not matches:
        raise ValueError(f'missing source input {pattern}')
    for path in matches:
        if not path.is_file() or path.resolve() != path or any(
                part.startswith('.') and part not in {'.gitignore', '.env.testnet.example'}
                for part in path.relative_to(root).parts):
            raise ValueError(f'unexpected source path {path.relative_to(root)}')
        files.append(path)

output = root / 'output/artifact/pvgss-anonymous.tar.gz'
output.parent.mkdir(parents=True, exist_ok=True)
manifest = []
stream = io.BytesIO()
with gzip.GzipFile(filename='', fileobj=stream, mode='wb', mtime=0) as compressed:
    with tarfile.open(fileobj=compressed, mode='w', format=tarfile.USTAR_FORMAT) as archive:
        def add(name, data, executable=False):
            info = tarfile.TarInfo('pvgss/' + name)
            info.size = len(data)
            info.mode = 0o755 if executable else 0o644
            info.uid = info.gid = info.mtime = 0
            info.uname = info.gname = ''
            archive.addfile(info, io.BytesIO(data))

        for path in sorted(files):
            name = path.relative_to(root).as_posix()
            data = path.read_bytes()
            if re.search(rb'/(?:Users|home)/[A-Za-z0-9_.-]+/', data) or re.search(rb'file:[/]{2,3}[^\s\x22\x27]+', data):
                raise ValueError(f'local path found in {name}')
            if re.search(rb'github\.com/[^/\s]+/pvgss\b', data):
                raise ValueError(f'non-anonymous project URL found in {name}')
            if re.search(rb'[\w.+-]+@[\w.-]+\.[a-zA-Z]{2,}\b', data):
                raise ValueError(f'email address found in {name}')
            if name == '.env.testnet.example' and any(
                    line.split(b'=', 1)[-1].strip() for line in data.splitlines()
                    if b'=' in line and not line.lstrip().startswith(b'#')):
                raise ValueError('the example environment must contain only empty settings')
            add(name, data, path.suffix == '.sh')
            manifest.append(hashlib.sha256(data).hexdigest() + '  ' + name)
        add('MANIFEST.sha256', ('\n'.join(manifest) + '\n').encode())
output.write_bytes(stream.getvalue())
print(f'Wrote {output.relative_to(root)} ({len(files)} files).')
