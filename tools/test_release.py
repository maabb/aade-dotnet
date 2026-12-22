"""Regression checks against the packages built by VerifyPackage.ps1."""
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
import unittest
from zipfile import ZipFile
from release import ROOT, stage, check_assembly


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        for archive in (ROOT / 'artifacts').glob('*.nupkg'):
            shutil.copyfile(archive, self.folder / archive.name)
        self.output = self.folder / 'release'

    def test_unexpected_payload_blocks_all_packages(self):
        with ZipFile(next(self.folder.glob('Aade.Web.Defense.*.nupkg')), 'a') as archive:
            archive.writestr('private.log', b'fixture')
        with self.assertRaisesRegex(ValueError, 'unexpected'):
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
