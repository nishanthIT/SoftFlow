"""Bounded file I/O; samples are never executed by the application host."""
import hashlib
import io
import struct
import codecs
from contextlib import contextmanager
from pathlib import Path

@contextmanager
def opened(sample):
    if isinstance(sample,(bytes,bytearray)):
        with io.BytesIO(sample) as f: yield f
    else:
        with Path(sample).open('rb') as f: yield f

def length(sample):
    return len(sample) if isinstance(sample,(bytes,bytearray)) else Path(sample).stat().st_size

def hashes(sample):
    sums={name:hashlib.new(name) for name in ('sha256','sha1','md5')}
    with opened(sample) as f:
        while chunk:=f.read(1024*1024):
            for digest in sums.values(): digest.update(chunk)
    return {name:digest.hexdigest() for name,digest in sums.items()}

FORMATS = {'.exe': 'PE executable', '.msi': 'Windows Installer package', '.bat': 'Windows batch script'}

def extension(filename):
    suffix = Path(filename.replace('\\', '/')).suffix.lower()
    if suffix not in FORMATS: raise ValueError('Only .exe, .msi and .bat files are accepted')
    return suffix

def provider_filename(filename):
    # Providers need the real format, not the customer's potentially sensitive name.
    return 'sample' + extension(filename)

def batch_encoding(header):
    return 'utf-16' if header.startswith((b'\xff\xfe', b'\xfe\xff')) else 'utf-8-sig' if header.startswith(b'\xef\xbb\xbf') else 'latin-1'

def validate(sample, filename='sample.exe'):
    suffix = extension(filename)
    if suffix == '.msi':
        validate_msi(sample)
    elif suffix == '.bat':
        validate_batch(sample)
    else:
        validate_pe(sample)
    return {'format': FORMATS[suffix], 'extension': suffix, 'validated': True}

def validate_batch(sample):
    # Stream the entire script; a text prefix must not hide a binary payload.
    with opened(sample) as f:
        header = f.read(4); f.seek(0)
        decoder = codecs.getincrementaldecoder(batch_encoding(header))()
        nonempty = False
        while True:
            chunk = f.read(1024*1024)
            try: text = decoder.decode(chunk, final=not chunk)
            except UnicodeError: raise ValueError('Invalid batch script text encoding')
            if any(ord(c) < 32 and c not in '\t\r\n\x1a' for c in text) or '\x7f' in text:
                raise ValueError('Batch scripts must contain text, not binary data')
            nonempty |= bool(text.strip('\ufeff\x1a \t\r\n'))
            if not chunk: break
        if not nonempty: raise ValueError('Batch script is empty')

def validate_msi(sample):
    # Inspect CFB header and root CLSID, without invoking Windows Installer or
    # extracting embedded content. A generic OLE document renamed .msi is rejected.
    size = length(sample)
    with opened(sample) as f:
        header = f.read(512)
        if len(header) != 512 or header[:8] != bytes.fromhex('d0cf11e0a1b11ae1'):
            raise ValueError('Invalid MSI compound-file header')
        version, byte_order, shift, mini_shift = struct.unpack_from('<HHHH', header, 26)
        if (version, shift) not in ((3, 9), (4, 12)) or byte_order != 0xfffe or mini_shift != 6:
            raise ValueError('Unsupported MSI compound-file layout')
        sector_size = 1 << shift
        directory = struct.unpack_from('<I', header, 48)[0]
        offset = (directory + 1) * sector_size
        if size % sector_size or offset + sector_size > size:
            raise ValueError('Invalid MSI directory offset or truncated package')
        f.seek(offset); root = f.read(128)
        if root[66] != 5 or root[80:96] != bytes.fromhex('84100c0000000000c000000000000046'):
            raise ValueError('File is not a Windows Installer MSI package')

def validate_pe(sample):
    size=length(sample)
    with opened(sample) as f:
        header=f.read(64)
        if len(header)<64 or header[:2]!=b'MZ':raise ValueError('Invalid DOS header')
        offset=struct.unpack_from('<I',header,60)[0]
        if offset+24>size:raise ValueError('Invalid PE header offset')
        f.seek(offset);header=f.read(24)
        if header[:4]!=b'PE\0\0':raise ValueError('Invalid PE header')
        characteristics=struct.unpack_from('<H',header,22)[0]
        if not characteristics&2:raise ValueError('PE is not executable')
        if characteristics&0x2000:raise ValueError('DLL submissions are unsupported; submit a Windows EXE')
        if struct.unpack_from('<H',header,4)[0] not in (0x14c,0x8664):raise ValueError('Unsupported executable architecture')

def post(client,url,sample,filename='sample.exe',**kwargs):
    with opened(sample) as f:
        return client.post(url,files={'file':(filename,f,'application/octet-stream')},**kwargs)
