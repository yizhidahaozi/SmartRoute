# -*- coding: utf-8 -*-
"""发布打包脚本（本机与 GitHub Actions 共用，只依赖标准库）

用法：
    python package.py --tag v2.3     # 省略 --tag 时读 smartroute.py 里的 APP_VERSION

前置：已经运行过 PyInstaller SmartRoute.spec，生成了 dist/SmartRoute.exe
产出：
    dist/SmartRoute-<tag>-win64.exe   发布用主程序
    SmartRoute-<tag>-source.zip      源码包（含出厂配置、README、LICENSE、tests.py 等）
    build-sha256.txt                 两个文件的 SHA256 清单
"""
import argparse
import hashlib
import io
import re
import shutil
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SRC_FILES = [
    "smartroute.py", "rules.json", "update.json", "china_ip_list.txt",
    "smartroute.ico", "README.md", "LICENSE", "SmartRoute.spec",
    "build.bat", "tests.py", "package.py",
]


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def app_version():
    text = io.open(ROOT / "smartroute.py", encoding="utf-8").read()
    m = re.search(r'APP_VERSION\s*=\s*"([^"]+)"', text)
    if not m:
        raise SystemExit("错误：smartroute.py 里找不到 APP_VERSION")
    return m.group(1)


def main():
    ap = argparse.ArgumentParser(description="SmartRoute 发布打包")
    ap.add_argument("--tag", default="", help="版本标签，如 v2.3；省略则取 APP_VERSION")
    args = ap.parse_args()
    tag = args.tag.strip() or ("v" + app_version())
    if not tag.startswith("v"):
        tag = "v" + tag

    exe_in = ROOT / "dist" / "SmartRoute.exe"
    if not exe_in.exists():
        raise SystemExit("错误：找不到 dist/SmartRoute.exe，请先运行 PyInstaller SmartRoute.spec")

    exe_out = ROOT / "dist" / ("SmartRoute-%s-win64.exe" % tag)
    shutil.copyfile(exe_in, exe_out)

    zip_out = ROOT / ("SmartRoute-%s-source.zip" % tag)
    with zipfile.ZipFile(zip_out, "w", zipfile.ZIP_DEFLATED) as z:
        for rel in SRC_FILES:
            p = ROOT / rel
            if not p.exists():
                raise SystemExit("错误：缺少文件 %s" % rel)
            z.write(p, "SmartRoute/" + rel)

    lines = ["%s  %s" % (sha256_file(p), p.name) for p in (exe_out, zip_out)]
    (ROOT / "build-sha256.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("打包完成（tag=%s）：" % tag)
    for line in lines:
        print(" ", line)


if __name__ == "__main__":
    main()
