"""Static verification only: never launch the original or touch Steam / network."""
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import build_offline as app


class OfflineBuildTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.original = app.SOURCE.read_bytes()
        cls.output, cls.manifest = app.patch_bytes(cls.original)

    def test_exactly_four_return_stubs_and_no_other_byte_changes(self):
        layout = app.sections(self.original)
        allowed = set()
        for _, rva, _ in app.PATCHES:
            offset = app.file_offset(layout, rva, len(app.DISABLED))
            self.assertEqual(self.output[offset:offset+3], b'\x31\xc0\xc3')
            allowed.update(range(offset, offset+3))
        actual = {i for i, (a, b) in enumerate(zip(self.original, self.output)) if a != b}
        self.assertEqual(actual, allowed)
        self.assertEqual(len(self.output), len(self.original))
        self.assertEqual(self.manifest['changed_bytes'], 12)

    def test_original_resources_and_embedded_dll_are_identical(self):
        layout = app.sections(self.original)
        for section in layout:
            if section['name'] != '.text':
                offset, size = section['offset'], section['size']
                self.assertEqual(self.output[offset:offset+size], self.original[offset:offset+size])
        self.assertEqual(self.manifest['embedded_dll_sha256'], app.DLL_SHA256)

    def test_unknown_or_previously_patched_inputs_are_rejected(self):
        for data in (b'not an exe', self.output, self.original[:-1], self.original+b'\0'):
            with self.subTest(size=len(data)), self.assertRaisesRegex(ValueError, 'SHA-256 mismatch'):
                app.patch_bytes(data)

    def test_original_input_cannot_be_overwritten(self):
        with self.assertRaisesRegex(ValueError, 'overwrite'):
            app.build(app.SOURCE, app.SOURCE, app.ROOT/'build'/'unused.json')

    def test_build_writes_verified_output_and_manifest(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder)/'SteamBPF.exe'
            manifest = app.build(app.SOURCE, output, Path(folder)/'manifest.json')
            self.assertEqual(app.digest(output.read_bytes()), manifest['output_sha256'])
            self.assertEqual(app.digest(app.SOURCE.read_bytes()), app.SOURCE_SHA256)


if __name__ == '__main__':
    unittest.main()
