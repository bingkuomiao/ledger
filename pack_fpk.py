#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
离线重打包飞牛 fpk（NAS 上的 fnpack 不可用时的替代方案）。

fnpack 产物的真实结构：
  外层的 .fpk 其实是 **gzip 压缩的 tar**（不是裸 tar），内部包含
    app.tgz       —— 应用载荷，同样是 gzip 压缩的 tar（index.html / server.py / ui / config ...）
    cmd/          —— 安装/卸载/升级回调脚本（需 0755）
    config/       —— privilege / resource
    ICON.PNG / ICON_256.PNG
    manifest      —— 文本，checksum = app.tgz 的 MD5
    wizard/install
  裸 tar 会被飞牛判为「无效 fpk」。

用法：
  python pack_fpk.py --template worker-ledger-2.0.0.fpk \
                     --out worker-ledger-2.0.0-fix3.fpk \
                     --app index.html --app server.py [--manifest manifest]
"""
import argparse
import gzip
import hashlib
import io
import os
import shutil
import sys
import tarfile
import tempfile

# 外层文件顺序与权限，尽量与 fnpack 产物一致
OUTER_ORDER = [
    ('app.tgz', 0o644),
    ('cmd', 0o755),
    ('cmd/config_callback', 0o755),
    ('cmd/config_init', 0o755),
    ('cmd/install_callback', 0o755),
    ('cmd/install_init', 0o755),
    ('cmd/main', 0o755),
    ('cmd/uninstall_callback', 0o755),
    ('cmd/uninstall_init', 0o755),
    ('cmd/upgrade_callback', 0o755),
    ('cmd/upgrade_init', 0o755),
    ('config', 0o755),
    ('config/privilege', 0o644),
    ('config/resource', 0o644),
    ('ICON.PNG', 0o644),
    ('ICON_256.PNG', 0o644),
    ('manifest', 0o644),
    ('wizard', 0o755),
    ('wizard/install', 0o777),
]


def is_gzip(path):
    with open(path, 'rb') as f:
        return f.read(2) == b'\x1f\x8b'


def extract(archive, dest):
    if is_gzip(archive):
        with gzip.open(archive, 'rb') as gz:
            data = gz.read()
        with tarfile.open(fileobj=io.BytesIO(data)) as tf:
            tf.extractall(dest)
    else:
        with tarfile.open(archive, 'r:') as tf:
            tf.extractall(dest)


def add_path(tf, full, arcname, mode):
    ti = tf.gettarinfo(full, arcname=arcname)
    ti.uid = ti.gid = 0
    ti.uname = ti.gname = 'root'
    ti.mode = mode
    ti.mtime = int(os.path.getmtime(full))
    if ti.isdir():
        tf.addfile(ti)
    else:
        with open(full, 'rb') as f:
            tf.addfile(ti, f)


def build_app_tgz(app_dir, order, out_path):
    with tarfile.open(out_path, 'w', format=tarfile.USTAR_FORMAT) as tf:
        for name, mode in order:
            add_path(tf, os.path.join(app_dir, name.replace('/', os.sep)), name, mode)
    with open(out_path, 'rb') as f:
        raw = f.read()
    with open(out_path, 'wb') as fo, gzip.GzipFile(filename='', mode='wb', fileobj=fo, mtime=0) as gz:
        gz.write(raw)


def build_fpk(stage, out_path):
    tmp_tar = out_path + '.tar'
    with tarfile.open(tmp_tar, 'w', format=tarfile.USTAR_FORMAT) as tf:
        for name, mode in OUTER_ORDER:
            add_path(tf, os.path.join(stage, name.replace('/', os.sep)), name, mode)
    with open(tmp_tar, 'rb') as f:
        raw = f.read()
    with open(out_path, 'wb') as fo, gzip.GzipFile(filename='', mode='wb', fileobj=fo, mtime=0) as gz:
        gz.write(raw)
    os.remove(tmp_tar)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--template', required=True, help='已有的 fpk（作为骨架）')
    ap.add_argument('--out', required=True)
    ap.add_argument('--app', action='append', default=[], help='要替换进 app.tgz 的文件，可多次指定')
    ap.add_argument('--manifest', help='本地 manifest（用它的 changelog 覆盖）')
    ap.add_argument('--keep-version', help='强制写入的版本号')
    args = ap.parse_args()

    work = tempfile.mkdtemp(prefix='fpk_')
    stage = os.path.join(work, 'stage')
    appdir = os.path.join(stage, 'app')
    os.makedirs(appdir, exist_ok=True)

    extract(args.template, stage)
    app_tgz = os.path.join(stage, 'app.tgz')
    extract(app_tgz, appdir)

    for f in args.app:
        shutil.copy2(f, os.path.join(appdir, os.path.basename(f)))

    # app.tgz 内部条目顺序沿用原包
    with tarfile.open(app_tgz) as tf:
        inner = [(m.name, 0o755 if m.isdir() else 0o644) for m in tf.getmembers()]
    os.remove(app_tgz)
    build_app_tgz(appdir, inner, app_tgz)

    md5 = hashlib.md5(open(app_tgz, 'rb').read()).hexdigest()

    man_path = os.path.join(stage, 'manifest')
    lines = open(man_path, encoding='utf-8').read().splitlines()
    changelog = None
    version = None
    if args.manifest:
        for ln in open(args.manifest, encoding='utf-8').read().splitlines():
            k = ln.split('=', 1)[0].strip()
            if k == 'changelog':
                changelog = ln.split('=', 1)[1]
            elif k == 'version':
                version = ln.split('=', 1)[1].strip()
    out_lines = []
    for ln in lines:
        k = ln.split('=', 1)[0].strip()
        if k == 'checksum':
            out_lines.append('checksum              = ' + md5)
        elif k == 'changelog' and changelog is not None:
            out_lines.append('changelog             =' + changelog)
        elif k == 'version' and (args.keep_version or version):
            out_lines.append('version               = ' + (args.keep_version or version))
        else:
            out_lines.append(ln)
    open(man_path, 'w', encoding='utf-8', newline='\n').write('\n'.join(out_lines) + '\n')

    build_fpk(stage, args.out)
    shutil.rmtree(work, ignore_errors=True)
    print('built %s (app.tgz md5 %s)' % (args.out, md5))


if __name__ == '__main__':
    sys.exit(main())
