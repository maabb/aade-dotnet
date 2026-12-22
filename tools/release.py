"""Validate the local AADE preview archives and stage only reviewed package files."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import re
import sys
from tempfile import TemporaryDirectory
from xml.etree import ElementTree as ET
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
TESTING = 'Aade.Authorization.Testing'
PACKAGES = ('Aade.Authorization.Guard', TESTING, 'Aade.Web.Defense')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def check_assembly(data):
    require(data.startswith(b'MZ'), 'Invalid assembly')
    # CodeView stores a 4-byte signature, GUID and age before the PDB path.
    paths = re.findall(rb'RSDS.{20}([^\0]+\.pdb)\0', data, re.DOTALL)
    require(len(paths) == 1 and paths[0].replace(b'\\', b'/').startswith(b'/_/'),
            'Missing or private debug path in assembly')


def inspect(data, name, version):
    with ZipFile(BytesIO(data)) as package:
        entries = package.namelist()
        expected = {'_rels/.rels', '[Content_Types].xml', 'README.md', 'LICENSE',
                    name + '.nuspec', f'lib/net8.0/{name}.dll', f'lib/net10.0/{name}.dll'}
        if name == TESTING:
            expected.add('build/' + TESTING + '.targets')
        metadata = [p for p in entries if re.fullmatch(
            r'package/services/metadata/core-properties/(?:nuget|[a-fA-F0-9]{32})\.psmdcp', p)]
        require(len(metadata) == 1 and len(entries) == len(expected) + 1
                and set(entries) == expected.union(metadata), f'{name} unexpected or duplicate files')
        require(package.testzip() is None, f'{name} corrupt archive')
        for item in expected:
            if item.endswith('.dll'):
                assembly = package.read(item)
                check_assembly(assembly)
                _, framework, filename = item.split('/')
                built = ROOT / 'src' / name / 'bin' / 'Release' / framework / filename
                require(assembly == built.read_bytes(), f'{name} {framework} assembly differs from Release build')
            if item in ('README.md', 'LICENSE') or item.startswith('build/'):
                source = ROOT / item if item == 'LICENSE' else ROOT / 'src' / name / item
                require(package.read(item) == source.read_bytes(), f'{name} stale {item}')
        meta = ET.fromstring(package.read(name + '.nuspec')).find('{*}metadata')
        for key, value in {'id': name, 'version': version, 'license': 'MIT',
                           'readme': 'README.md', 'authors': 'AADE contributors'}.items():
            require(meta.findtext('{*}' + key) == value, f'{name} wrong {key}')
        dependencies = [(group.get('targetFramework'), dep.get('id'), dep.get('version'))
                        for group in meta.findall('{*}dependencies/{*}group') for dep in group]
        allowed = [('net10.0', 'Microsoft.AspNetCore.TestHost', '10.0.16')] if name == TESTING else []
        require(dependencies == allowed and len(meta.findall('.//{*}dependency')) == len(allowed),
                f'{name} dependency change needs review')


def package_version(name):
    project = ET.parse(ROOT / 'src' / name / (name + '.csproj'))
    version = project.findtext('PropertyGroup/Version')
    require(re.fullmatch(r'\d+\.\d+\.\d+-preview\.\d+', version), 'Expected preview version')
    return version


def stage(folder):
    target = folder / 'release'
    files = {}
    for name in PACKAGES:
        version = package_version(name)
        filename = f'{name}.{version}.nupkg'
        data = (folder / filename).read_bytes()
        inspect(data, name, version)
        files[filename] = data
    files['SHA256SUMS'] = ''.join(
        f'{sha256(data).hexdigest()}  {path}\n' for path, data in sorted(files.items())
    ).encode('ascii')
    if target.exists():
        require(not target.is_symlink() and {p.name for p in target.iterdir()} == set(files)
                and all(not (target / p).is_symlink() and (target / p).read_bytes() == data
                        for p, data in files.items()),
                'Previous release differs. Use a clean checkout to stage a new build.')
    else:
        with TemporaryDirectory(dir=folder) as temp:
            pending = Path(temp) / 'pending'
            pending.mkdir()
            for p, data in files.items():
                (pending / p).write_bytes(data)
            pending.rename(target)
    print(files['SHA256SUMS'].decode(), end='')


if __name__ == '__main__':
    if sys.version_info < (3, 10):
        raise SystemExit('Python 3.10 or later required')
    stage(ROOT / 'artifacts')
