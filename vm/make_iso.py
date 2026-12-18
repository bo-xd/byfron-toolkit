#!/usr/bin/env python3
# make_iso.py — inject autounattend.xml + eidolon tools into the Windows ISO.
# Usage: make_iso.py <Win10.iso> <out.iso>   (pycdlib, venv-local)
import sys, os
import pycdlib

src, dst = sys.argv[1], sys.argv[2]
iso = pycdlib.PyCdlib()
iso.open(src)
try:
    iso.add_file('vm/autounattend.xml', '/AUTOUNATTEND.XML;1')
except Exception as e:
    print('[i] autounattend:', e)
os.makedirs('vm/iso-extras', exist_ok=True)
for f in os.listdir('vm/iso-extras'):
    try:
        iso.add_file(f'vm/iso-extras/{f}', f'/EIDOLON_{f.upper()};1')
    except Exception as e:
        print('[i]', f, e)
iso.write(dst)
iso.close()
print(f'[+] wrote {dst} ({os.path.getsize(dst)} bytes)')
