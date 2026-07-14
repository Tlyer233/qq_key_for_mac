# qq\_key\_for\_mac

> 参考 [https://github.com/NapNeko/qq\_dump\_db ](https://github.com/NapNeko/qq_dump_db)
>
> 原仓库只支持win的解密

在极为安全的情况下，自动提取 Mac QQ (NT) 的 SQLCipher 数据库加密密钥。

## 验证可运行版本

**Mac QQ  6.9.93**（基于 NT 架构的 Electron 版本）

## 原理

Mac QQ 将聊天记录保存在本地 SQLCipher 加密数据库中（`nt_db/` 目录下），加密密钥仅在 QQ 进程内存中存在。

本工具通过 macOS Mach 内核接口（`task_for_pid` + `mach_vm_read`）**纯外部读取** QQ 进程内存，搜索 `x'<64hex_key><32hex_salt>'` 模式的 SQLCipher PRAGMA key 字符串，与数据库文件的 salt 交叉匹配后输出密钥。

## 为什么安全

| 特性         | 说明                             |
| ---------- | ------------------------------ |
| **无注入**    | 不 inject 任何代码/DLL 到 QQ 进程      |
| **无 Hook** | 不修改 QQ 的任何函数或内存                |
| **无调试**    | 不 attach 调试器，不暂停进程             |
| **纯外部读取**  | 仅使用操作系统内核提供的 `mach_vm_read` 接口 |
| **极短窗口**   | 扫描耗时 1-2 秒，随用随走                |

QQ 作为用户态应用，**技术上无法检测内核级内存读取操作**。

## 使用方式

> **注意：** 运行前请先登录 Mac QQ，确保 QQ 进程正在运行。

```bash
# 1. 安装依赖
pip3 install cryptography --break-system-packages

# 2. 运行（自动检测 QQ 数据库目录）
sudo python3 dump_qq_key_mac.py

# 3. 指定数据库目录
sudo python3 dump_qq_key_mac.py --db-dir /path/to/nt_db

# 4. 指定输出文件
sudo python3 dump_qq_key_mac.py -o my_keys.json
```

解密后的密钥文件 `mac_keys.json` 格式：

```json
{
  "nt_msg.db": {"enc_key": "845e6c30bd6e366d..."},
  "profile_info.db": {"enc_key": "47830965e20c7d2b..."},
  "group_info.db": {"enc_key": "3552edfb9eab5cb4..."}
}
```

## 文件说明

| 文件                      | 说明                                          |
| ----------------------- | ------------------------------------------- |
| `dump_qq_key_mac.py`    | 一键脚本：编译 C 扫描器 → sudo 运行 → HMAC 验证 → 输出 JSON |
| `find_all_keys_macos.c` | C 内存扫描器源码（Mach VM API）                      |

## 解密参数

拿到密钥后，可直接用 AES-256-CBC 解密数据库：

| 参数      | 值                              |
| ------- | ------------------------------ |
| 文件头偏移   | 1024 字节（QQ 自定义头，跳过）            |
| 页大小     | 4096                           |
| 加密算法    | AES-256-CBC                    |
| HMAC 算法 | HMAC-SHA1                      |
| 每页保留    | 48 字节（16 IV + 20 HMAC + 12）    |
| 密钥格式    | 内存中的密钥即为最终 AES 密钥，无需 PBKDF2 派生 |

## License

MIT
