#!/usr/bin/env python3
"""Print versionName and versionCode out of a built APK's binary AndroidManifest.

Reads the manifest inside the APK, not the source tree: this is the value a phone
will show, so it is the only value a version gate can trust.
Usage: apk-version.py <app.apk>   ->  versionName=0.4.13 versionCode=4013
"""
import sys, zipfile, struct

def axml_manifest(zf):
    data = zf.read('AndroidManifest.xml')
    # string pool
    pos = 8
    strs = []
    while pos < len(data):
        t, hs, size = struct.unpack_from('<HHI', data, pos)
        if t == 0x0001:  # string pool
            cnt, styc, flags, sstart, systart = struct.unpack_from('<IIIII', data, pos+8)
            utf8 = (flags & (1<<8)) != 0
            offs = struct.unpack_from('<%dI' % cnt, data, pos+28)
            base = pos + sstart
            for o in offs:
                p = base + o
                if utf8:
                    # two lengths then bytes
                    l = data[p]; p += 1
                    if l & 0x80: p += 1
                    l2 = data[p]; p += 1
                    if l2 & 0x80:
                        l2 = ((l2 & 0x7f) << 8) | data[p]; p += 1
                    strs.append(data[p:p+l2].decode('utf-8', 'replace'))
                else:
                    l = struct.unpack_from('<H', data, p)[0]; p += 2
                    strs.append(data[p:p+l*2].decode('utf-16-le', 'replace'))
            return data, strs
        pos += size
    raise SystemExit('no string pool')

def find_attrs(data, strs):
    # scan for start element chunks and pull attributes
    out = {}
    pos = 8
    while pos < len(data):
        t, hs, size = struct.unpack_from('<HHI', data, pos)
        if t == 0x0102:  # START_ELEMENT
            ns, name, astart, asize, acount = struct.unpack_from('<IIHHH', data, pos+16)
            for i in range(acount):
                a = pos + 16 + astart + i*asize
                ans, aname, raw, asize2, r0, dtype, adata = struct.unpack_from('<IIIHBBI', data, a)
                if raw != 0xFFFFFFFF and raw < len(strs):
                    val = strs[raw]
                elif dtype == 0x03:
                    val = strs[adata] if adata < len(strs) else str(adata)
                else:
                    val = str(adata)
                key = strs[aname] if aname < len(strs) else str(aname)
                out.setdefault(key, val)
        pos += size
    return out

zf = zipfile.ZipFile(sys.argv[1])
data, strs = axml_manifest(zf)
attrs = find_attrs(data, strs)
print('versionName=%s versionCode=%s' % (attrs.get('versionName'), attrs.get('versionCode')))
