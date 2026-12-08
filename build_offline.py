"""Reproduce the supplied 2.0.1.0 program with cloud contribution disabled."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct

ROOT = Path(__file__).resolve().parent
SOURCE = Path(os.environ.get('STEAMBPF_ORIGINAL_SOURCE', ROOT / 'upstream' / 'SteamFamily-2.0.1.exe.bin'))
SOURCE_SHA256 = 'fd7099a03e2a72a4f1d3c0d6047b2ae56784ad08d7fff50e916d5d1e04785fd4'
DLL_SHA256 = '281ef24f919a27d01f5590aba79f04f8285891f29b01ccca613084b49a7db68f'
DISABLED = bytes.fromhex('31 C0 C3')  # xor eax, eax; ret (Windows x64).
PATCHES = (
    ('cloud_sync_worker', 0x4900, bytes.fromhex('48 89 5C 24 10 48 89 74 24 18 48 89 7C 24 20 55')),
    ('https_request', 0x2920, bytes.fromhex('40 53 55 56 57 41 54 41 55 41 56 41 57 B8 78 00')),
    ('cloud_id_download', 0x2C30, bytes.fromhex('48 89 5C 24 18 55 56 57 41 56 41 57 48 8D 6C 24')),
    ('cloud_record_upload', 0x4220, bytes.fromhex('48 89 5C 24 20 55 56 57 41 54 41 55 41 56 41 57')),
)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def sections(data):
    """Parse only the PE layout needed for verified RVA-to-file mapping."""
    if data[:2] != b'MZ':
        raise ValueError('Not a PE executable')
    nt = struct.unpack_from('<I', data, 0x3C)[0]
    if data[nt:nt+4] != b'PE\0\0':
        raise ValueError('Invalid PE signature')
    machine, count = struct.unpack_from('<HH', data, nt+4)
    optional_size = struct.unpack_from('<H', data, nt+20)[0]
    if machine != 0x8664 or struct.unpack_from('<H', data, nt+24)[0] != 0x20B:
        raise ValueError('Requires the profiled native x64 executable')
    table = nt+24+optional_size
    result = []
    for index in range(count):
        offset = table+40*index
        name = data[offset:offset+8].rstrip(b'\0').decode('ascii')
        virtual_size, rva, raw_size, raw_offset = struct.unpack_from('<IIII', data, offset+8)
        if raw_offset+raw_size > len(data):
            raise ValueError('Section extends beyond input')
        result.append(dict(name=name, rva=rva, virtual_size=virtual_size,
                           size=raw_size, offset=raw_offset))
    return result


def file_offset(layout, rva, count):
    for section in layout:
        relative = rva-section['rva']
        if 0 <= relative and relative+count <= section['size']:
            return section['offset']+relative
    raise ValueError('Patch RVA is outside file-backed sections')


def patch_bytes(source):
    if digest(source) != SOURCE_SHA256:
        raise ValueError('Source SHA-256 mismatch. Refusing an unknown or already modified executable.')
    layout = sections(source)
    output = bytearray(source)
    changes = []
    permitted = set()
    for name, rva, expected in PATCHES:
        offset = file_offset(layout, rva, len(expected))
        if source[offset:offset+len(expected)] != expected:
            raise ValueError('Unexpected function entry: '+name)
        output[offset:offset+len(DISABLED)] = DISABLED
        permitted.update(range(offset, offset+len(DISABLED)))
        changes.append(dict(name=name, rva=hex(rva), file_offset=hex(offset),
                            before=source[offset:offset+len(DISABLED)].hex(), after=DISABLED.hex()))
    output = bytes(output)
    actual = {index for index, (before, after) in enumerate(zip(source, output)) if before != after}
    if len(source) != len(output) or actual != permitted:
        raise ValueError('Unexpected changes outside the four disabled function entries')
    resource = next(section for section in layout if section['name'] == '.rsrc')
    start, size = resource['offset'], resource['size']
    if source[start:start+size] != output[start:start+size]:
        raise ValueError('Original UI / DLL resources changed')
    dll_offset = file_offset(layout, 0xBE6A8, 542720)
    if digest(output[dll_offset:dll_offset+542720]) != DLL_SHA256:
        raise ValueError('Original embedded DLL changed')
    manifest = dict(
        source_sha256=SOURCE_SHA256, output_sha256=digest(output),
        source_version='2.0.1.0', output_size=len(output), changed_bytes=len(actual),
        patches=changes, resource_sha256=digest(output[start:start+size]),
        embedded_dll_sha256=DLL_SHA256,
        behavior='Original interface, options, native core, and resources preserved. Cloud synchronization worker and its HTTP helpers return immediately.',
        validation='Exact input hash, function entry bytes, 12-byte difference allowlist, unchanged resource section and embedded DLL. Full application not executed by this build.',
    )
    return output, manifest


def build(source_path, output_path, manifest_path):
    source_path, output_path = Path(source_path), Path(output_path)
    if source_path.resolve() == output_path.resolve():
        raise ValueError('Output must not overwrite the original executable')
    output, manifest = patch_bytes(source_path.read_bytes())
    output_path.parent.mkdir(parents=True, exist_ok=True)
    temporary = output_path.with_suffix(output_path.suffix+'.tmp')
    temporary.write_bytes(output)
    temporary.replace(output_path)
    manifest_path = Path(manifest_path)
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(json.dumps(manifest, indent=2)+'\n', encoding='utf-8')
    return manifest


def extract_payload(source_path, directory):
    """Package only the original DLL; the EXE cloud controller is excluded."""
    source = Path(source_path).read_bytes()
    if digest(source) != SOURCE_SHA256:
        raise ValueError('Source SHA-256 mismatch')
    layout = sections(source)
    offset = file_offset(layout, 0xBE6A8, 542720)
    payload = source[offset:offset+542720]
    if digest(payload) != DLL_SHA256:
        raise ValueError('Embedded original DLL verification failed')
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    (directory/'SteamFamily.dll').write_bytes(payload)
    manifest = dict(source_sha256=SOURCE_SHA256, module_sha256=DLL_SHA256,
                    module_size=len(payload), original_exe_bundled=False)
    (directory/'module.json').write_text(json.dumps(manifest, indent=2)+'\n', encoding='utf-8')
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, default=SOURCE)
    parser.add_argument('--output', type=Path, default=ROOT/'dist'/'SteamBPF.exe')
    parser.add_argument('--manifest', type=Path, default=ROOT/'build'/'offline-patch-manifest.json')
    parser.add_argument('--payload-only', action='store_true')
    parser.add_argument('--payload-dir', type=Path, default=ROOT/'payload')
    args = parser.parse_args()
    try:
        if args.payload_only:
            extract_payload(args.source, args.payload_dir)
            print('Extracted unchanged original DLL:', args.payload_dir)
            return
        manifest = build(args.source, args.output, args.manifest)
    except (OSError, ValueError) as error:
        parser.exit(1, str(error)+'\n')
    print('Built:', args.output)
    print('SHA-256:', manifest['output_sha256'])
    print('Verified: four disabled entries; original resources and embedded DLL unchanged.')


if __name__ == '__main__':
    main()
