#!/usr/bin/env python3
"""
dump_qq_key_mac.py — Mac QQ 数据库密钥自动提取工具

原理:
  1. 查找运行中的 QQ 进程 (pgrep QQ)
  2. 通过 Mach API (mach_vm_read) 纯外部读取进程内存
  3. 搜索 SQLCipher PRAGMA key 模式: x'<64hex_key><32hex_salt>'
  4. 与数据库中 salt 交叉匹配 → HMAC-SHA1 验证 → 输出 JSON

安全性: 无注入、无 Hook、无调试器，仅操作系统级内存读取

依赖: Python 3.10+, cryptography, cc (Xcode CLT)
用法: sudo python3 dump_qq_key_mac.py
"""
import argparse, hashlib, hmac as hmac_mod, json, os, struct
import subprocess, sys
from pathlib import Path

# ── SQLCipher 常量 ────────────────────────────────────────────────────────────
EXT_HEADER = 1024   # QQ 自定义文件头
PAGE_SIZE  = 4096   # 页大小
SALT_SIZE  = 16     # salt 长度
KEY_SIZE   = 32     # AES-256 密钥长度
IV_SIZE    = 16     # CBC IV
HMAC_SIZE  = 20     # HMAC-SHA1
RESERVE    = 48     # 每页保留: IV + HMAC
HMAC_MASK  = 0x3a   # HMAC salt 掩码
FAST_ITER  = 2      # HMAC key 派生迭代

# ── 路径 ───c───────────────────────────────────────────────────────────────────
SCRIPT_DIR = Path(__file__).resolve().parent
C_SRC      = SCRIPT_DIR / "find_all_keys_macos.c"
C_BIN      = Path("/tmp/find_qq_keys_macos")

QQ_BASE    = Path.home() / "Library/Containers/com.tencent.qq/Data/Library/Application Support/QQ"


def find_qq_db_dir():
    """自动检测 QQ 数据库目录 (nt_qq_<hash>/nt_db)"""
    if not QQ_BASE.is_dir():
        return None
    for d in sorted(QQ_BASE.iterdir(), reverse=True):
        if d.name.startswith("nt_qq_") and (d / "nt_db").is_dir():
            return str(d / "nt_db")
    return None


def verify_key_hmac(page1: bytes, enc_key: bytes) -> bool:
    """HMAC-SHA1 验证密钥"""
    salt = page1[:SALT_SIZE]
    hmac_salt_bytes = bytes(b ^ HMAC_MASK for b in salt)
    hmac_key = hashlib.pbkdf2_hmac('sha512', enc_key, hmac_salt_bytes, FAST_ITER, KEY_SIZE)
    de = PAGE_SIZE - RESERVE
    content = page1[SALT_SIZE:de]
    iv = page1[de:de + IV_SIZE]
    stored = page1[de + IV_SIZE:de + IV_SIZE + HMAC_SIZE]
    computed = hmac_mod.new(hmac_key, content + iv + struct.pack('<I', 1), hashlib.sha1).digest()
    return hmac_mod.compare_digest(computed, stored)


def compile_scanner():
    """编译 C 扫描器"""
    if C_BIN.exists() and C_SRC.stat().st_mtime < C_BIN.stat().st_mtime:
        return C_BIN
    print("[*] 编译内存扫描器...")
    r = subprocess.run(["cc", "-O2", "-o", str(C_BIN), str(C_SRC), "-framework", "Foundation"],
                       capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"编译失败:\n{r.stderr}")
    print("[*] 编译完成")
    return C_BIN


def run_scanner(bin_path: Path, db_dir: str) -> dict:
    """sudo 运行扫描器，返回 {db_name: passphrase}"""
    cwd = str(SCRIPT_DIR)
    # 用 Python 获取 QQ PID (非 sudo), 避免 C 程序内 pgrep 受 sudo 环境影响
    pr = subprocess.run(["pgrep", "-x", "QQ"], capture_output=True, text=True)
    qq_pid = pr.stdout.strip()
    if not qq_pid:
        raise RuntimeError("QQ 进程未找到, 请先登录 Mac QQ")
    print(f"[*] 扫描 QQ 进程内存 (需要 sudo, PID={qq_pid}, DB: {db_dir})...")
    # 通过命令行参数传 pid + db_dir (绕过 sudo 环境变量剥离)
    r = subprocess.run(
        ["sudo", str(bin_path), qq_pid, db_dir],
        cwd=cwd, capture_output=True, text=True
    )
    print(r.stdout)
    if r.returncode != 0:
        raise RuntimeError(f"扫描失败 (exit {r.returncode}):\n{r.stderr}")
    out = SCRIPT_DIR / "mac_keys.json"
    if not out.exists():
        raise RuntimeError("未生成 mac_keys.json")
    return json.loads(out.read_text())


def verify_keys(raw: dict, db_dir: str) -> dict:
    """PBKDF2 + HMAC-SHA1 验证密钥"""
    verified = {}
    for db_name, info in raw.items():
        hex_key = info.get("passphrase", "")
        if len(hex_key) != 64:
            continue
        enc_key = bytes.fromhex(hex_key)
        db_path = os.path.join(db_dir, db_name)
        if not os.path.exists(db_path):
            continue
        try:
            with open(db_path, "rb") as f:
                f.seek(EXT_HEADER)
                page1 = f.read(PAGE_SIZE)
            if len(page1) >= PAGE_SIZE and verify_key_hmac(page1, enc_key):
                verified[db_name] = {"enc_key": hex_key}
                print(f"  [OK] {db_name}")
            else:
                print(f"  [FAIL] {db_name}")
        except Exception as e:
            print(f"  [ERR] {db_name}: {e}")
    return verified


def main():
    ap = argparse.ArgumentParser(description="Mac QQ 数据库密钥提取工具 (QQ >= 6.9.93)")
    ap.add_argument("--db-dir", default=None, help="QQ nt_db 目录 (自动检测)")
    ap.add_argument("-o", "--output", default="mac_keys.json", help="输出 JSON 文件 (默认 mac_keys.json)")
    args = ap.parse_args()

    # 检查依赖
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # noqa: F401
    except ImportError:
        print("请先安装 cryptography: pip3 install cryptography --break-system-packages")
        sys.exit(1)

    # 自动检测 DB 目录
    db_dir = args.db_dir or find_qq_db_dir()
    if not db_dir:
        print("ERROR: 未找到 QQ 数据库目录，请用 --db-dir 指定")
        sys.exit(1)

    print(f"QQ DB 目录: {db_dir}")

    # 编译 + 扫描 + 验证
    bin_path = compile_scanner()
    raw = run_scanner(bin_path, db_dir)
    verified = verify_keys(raw, db_dir)

    if not verified:
        print("\nERROR: 无密钥验证通过")
        sys.exit(1)

    # 输出
    with open(args.output, "w") as f:
        json.dump(verified, f, indent=2, ensure_ascii=False)
    print(f"\n共 {len(verified)} 个密钥 → {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
