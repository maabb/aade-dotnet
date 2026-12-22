"""Regression checks against the packages built by VerifyPackage.ps1."""
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
import unittest
from zipfile import ZipFile
from release import ROOT, PACKAGES, package_version, stage, check_assembly


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        for name in PACKAGES:
            archive = ROOT / 'artifacts' / f'{name}.{package_version(name)}.nupkg'
            shutil.copyfile(archive, self.folder / archive.name)
        self.output = self.folder / 'release'

    def test_unexpected_payload_blocks_all_packages(self):
        with ZipFile(next(self.folder.glob('Aade.Web.Defense.*.nupkg')), 'a') as archive:
            archive.writestr('private.log', b'fixture')
        with self.assertRaisesRegex(ValueError, 'unexpected'):
            stage(self.folder)
        self.assertFalse(self.output.exists())

    def test_mislabeled_library_blocks_staging(self):
        name = 'Aade.Web.Defense'
        archive = next(self.folder.glob(name + '.*.nupkg'))
        with ZipFile(archive) as package:
            entries = {key: package.read(key) for key in package.namelist()}
        entries[f'lib/net10.0/{name}.dll'] = entries[f'lib/net8.0/{name}.dll']
        with ZipFile(archive, 'w') as package:
            for key, data in entries.items():
                package.writestr(key, data)
        with self.assertRaisesRegex(ValueError, 'assembly'):
            stage(self.folder)
        self.assertFalse(self.output.exists())

    def test_repeat_and_stale_manifest(self):
        stage(self.folder)
        stage(self.folder)
        manifest = self.output / 'SHA256SUMS'
        self.assertEqual(3, len(manifest.read_text().splitlines()))
        manifest.write_text('stale')
        with self.assertRaisesRegex(ValueError, 'differs'):
            stage(self.folder)

    def test_private_debug_path(self):
        for prefix in (b'/Users/fixture/', b'X:\\Users\\fixture\\'):
            with self.assertRaisesRegex(ValueError, 'private debug path'):
                check_assembly(b'MZRSDS' + bytes(20) + prefix + b'library.pdb\0')

    def test_missing_archive(self):
        with TemporaryDirectory() as folder:
            with self.assertRaises(FileNotFoundError):
                stage(Path(folder))
            self.assertFalse((Path(folder) / 'release').exists())


if __name__ == '__main__':
    unittest.main()
