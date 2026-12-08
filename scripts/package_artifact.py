#!/usr/bin/env python3
"""Create an anonymous source archive without local credentials or Git history."""

import gzip
import hashlib
import io
import os
import re
import tarfile
from pathlib import Path

root = Path(__file__).resolve().parents[1]
files = [root / name for name in
         ['README.md', 'go.mod', 'go.sum', 'main.go', '.gitignore', '.env.testnet.example']]
for name in ['bn128', 'crypto', 'cmd', 'compile', 'scripts', 'experiments', 'results', 'images']:
    for directory, dirs, names in os.walk(root / name, followlinks=False):
        dirs[:] = [d for d in dirs if d not in ['node_modules', '__pycache__', '.git']
                   and not (Path(directory) / d).is_symlink()]
        for name in names:
            path = Path(directory) / name
            relative = path.relative_to(root)
            if path.is_symlink() or name.startswith('.') or path.suffix in [
                    '.pyc', '.abi', '.bin', '.bin-runtime', '.tex', '.bib', '.cls', '.sty', '.bst',
                    '.aux', '.bbl', '.blg', '.fls', '.fdb_latexmk', '.pdf'] or name.endswith('.synctex.gz'):
                continue
            if relative.parts[0] == 'compile' and path.suffix not in ['.sol', '.sh', '.json']:
                continue
            files.append(path)

output = root / 'output/artifact/pvgss-anonymous.tar.gz'
output.parent.mkdir(parents=True, exist_ok=True)
manifest = []
with output.open('wb') as stream, gzip.GzipFile(filename='', fileobj=stream, mode='wb', mtime=0) as compressed:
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
            add(name, data, path.suffix == '.sh')
            manifest.append(hashlib.sha256(data).hexdigest() + '  ' + name)
        add('MANIFEST.sha256', ('\n'.join(manifest) + '\n').encode())
print(f'Wrote {output.relative_to(root)} ({len(files)} files).')
