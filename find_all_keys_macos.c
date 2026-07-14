/*
 * find_all_keys_macos.c - Mac QQ 进程内存密钥扫描器
 * 参考: wechat/get_key/find_all_keys_macos.c + NapNeko/qq_dump_db
 *
 * 原理:
 *   - task_for_pid() 获取 QQ 进程的 Mach task 端口 (纯外部, 无注入)
 *   - mach_vm_region / mach_vm_read 遍历可读可写内存区域
 *   - 搜索 x'<64hex_key><32hex_salt>' 模式 (SQLCipher PRAGMA key 格式)
 *   - 与 DB 文件中 salt (偏移 1024 字节后的前 16 字节) 交叉匹配
 *
 * 构建: cc -O2 -o find_all_keys_macos find_all_keys_macos.c -framework Foundation
 * 使用: sudo ./find_all_keys_macos
 *
 * 安全性: 全程只读, 不 inject/hook/debug QQ 进程
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <dirent.h>
#include <sys/stat.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>

/* ── 常量 ──────────────────────────────────────────────────────────────────── */
#define MAX_KEYS         256    /* 最大密钥候选数 */
#define KEY_SIZE          32    /* AES-256 密钥字节数 */
#define SALT_SIZE         16    /* SQLCipher salt 字节数 */
#define HEX_PATTERN_LEN   96    /* 64(hex key) + 32(hex salt) = 96 */
#define CHUNK_SIZE        (2 * 1024 * 1024)  /* 内存扫描块大小: 2MB */
#define QQ_CUSTOM_HEADER  1024  /* QQ 自定义文件头长度 (绕过) */
#define MAX_DBS           64    /* 最大数据库文件数 */

/* ── 数据结构 ──────────────────────────────────────────────────────────────── */
typedef struct {
    char key_hex[65];    /* 64 hex chars + null */
    char salt_hex[33];   /* 32 hex chars + null */
} key_entry_t;

/* ── 全局: 从 DB 文件收集的 salt 列表 ────────────────────────────────────────── */
static char g_db_salts[MAX_DBS][33];   /* salt hex 字符串 */
static char g_db_names[MAX_DBS][256];  /* 对应数据库文件名 */
static int  g_db_count = 0;            /* 已收集的数据库数量 */

/* ── DB salt 扫描目录 ── */
static const char *g_db_dir = NULL;

/* ── 辅助函数 ──────────────────────────────────────────────────────────────── */

/**
 * 从 QQ 加密数据库文件中提取 salt (偏移 1024 字节处读取 16 字节)
 * @param path 数据库文件绝对路径
 * @param salt_hex_out 输出: 32字符 hex salt
 * @returns 0=成功, -1=失败
 */
static int read_db_salt(const char *path, char *salt_hex_out) {
    FILE *f = fopen(path, "rb"); /* 以二进制只读打开 */
    if (!f) return -1; /* 打开失败 */

    /* 跳过 QQ 自定义 1024 字节头 */
    if (fseek(f, QQ_CUSTOM_HEADER, SEEK_SET) != 0) {
        fclose(f);
        return -1; /* seek 失败 */
    }

    /* 读取 16 字节 salt */
    unsigned char salt[SALT_SIZE];
    if (fread(salt, 1, SALT_SIZE, f) != SALT_SIZE) {
        fclose(f);
        return -1; /* 读取字节不足 */
    }
    fclose(f); /* 关闭文件 */

    /* 全零 salt 意味着未加密或空数据库, 跳过 */
    int all_zero = 1;
    for (int i = 0; i < SALT_SIZE; i++) {
        if (salt[i] != 0) { all_zero = 0; break; }
    }
    if (all_zero) return -1;

    /* 转为 hex 字符串 */
    for (int i = 0; i < SALT_SIZE; i++) {
        sprintf(salt_hex_out + i * 2, "%02x", salt[i]);
    }
    salt_hex_out[SALT_SIZE * 2] = '\0'; /* 32 hex chars + null */
    return 0;
}

/**
 * 收集指定目录下所有 .db 文件的 salt
 * @param db_dir 数据库目录绝对路径
 * @returns 找到的加密数据库数量
 */
static int collect_db_salts(const char *db_dir) {
    DIR *d = opendir(db_dir); /* 打开目录 */
    if (!d) {
        fprintf(stderr, "ERROR: cannot open DB dir: %s\n", db_dir);
        return 0; /* 目录不可访问 */
    }

    struct dirent *entry;
    while ((entry = readdir(d)) != NULL) {
        /* 只处理 .db 结尾的文件 */
        size_t len = strlen(entry->d_name);
        if (len < 3 || strcmp(entry->d_name + len - 3, ".db") != 0) continue;

        if (g_db_count >= MAX_DBS) break; /* 超出上限 */

        /* 拼接完整路径 */
        char fpath[512];
        snprintf(fpath, sizeof(fpath), "%s/%s", db_dir, entry->d_name);

        struct stat st;
        if (stat(fpath, &st) != 0 || !S_ISREG(st.st_mode)) continue; /* 非普通文件跳过 */

        /* 文件太小则跳过 (1024头 + 至少1页 4096) */
        if (st.st_size < QQ_CUSTOM_HEADER + 4096) continue;

        /* 读取 salt */
        char salt[33];
        if (read_db_salt(fpath, salt) != 0) continue;

        /* 保存 salt + 文件名 */
        strcpy(g_db_salts[g_db_count], salt);
        strncpy(g_db_names[g_db_count], entry->d_name, 255);
        g_db_names[g_db_count][255] = '\0';
        g_db_count++;
    }
    closedir(d); /* 关闭目录 */
    return g_db_count;
}

/**
 * 检查字符是否为 hex (0-9, a-f, A-F)
 * @param c 待检查字符
 * @returns 1=是hex, 0=不是
 */
static int is_hex_char(unsigned char c) {
    return (c >= '0' && c <= '9') ||
           (c >= 'a' && c <= 'f') ||
           (c >= 'A' && c <= 'F');
}

/**
 * 通过进程名查找 QQ 的 PID
 * @returns PID, -1=未找到
 */
static pid_t find_qq_pid(void) {
    /* 用 pgrep 查找进程名为 "QQ" 的 PID */
    FILE *fp = popen("pgrep -x QQ", "r");
    if (!fp) return -1;
    char buf[64];
    pid_t pid = -1;
    if (fgets(buf, sizeof(buf), fp)) pid = (pid_t)atoi(buf);
    pclose(fp);
    return pid;
}

/* ── 主程序 ────────────────────────────────────────────────────────────────── */
int main(int argc, char *argv[]) {
    /* ── 1. 确定 QQ 进程 PID ── */
    pid_t pid;
    if (argc >= 2) {
        pid = (pid_t)atoi(argv[1]); /* 通过命令行传入 PID */
    } else {
        pid = find_qq_pid(); /* 自动查找 */
    }
    if (pid <= 0) {
        fprintf(stderr, "QQ not running. Please log in to QQ first.\n");
        return 1;
    }
    printf("QQ PID: %d\n", pid);

    /* ── 2. 获取 Mach task 端口 ── */
    mach_port_t task;
    kern_return_t kr = task_for_pid(mach_task_self(), pid, &task);
    if (kr != KERN_SUCCESS) {
        fprintf(stderr, "task_for_pid failed: %d\n", kr);
        fprintf(stderr, "Run with sudo:\n  sudo %s\n", argv[0]);
        return 1;
    }
    printf("task_for_pid OK\n");

    /* ── 3. 收集所有 DB 文件的 salt ── */
    /* 优先使用命令行参数, 否则用环境变量 QQ_NT_DB */
    const char *db_dir = NULL;
    if (argc >= 3) {
        db_dir = argv[2]; /* 命令行传入 (不依赖 sudo 环境变量传递) */
    } else {
        db_dir = getenv("QQ_NT_DB"); /* 回退: 环境变量 */
    }
    if (!db_dir) {
        fprintf(stderr, "ERROR: db_dir not specified. Usage: %s [pid] <nt_db_path>\n", argv[0]);
        return 1;
    }
    printf("DB dir: %s\n", db_dir);

    int db_count = collect_db_salts(db_dir);
    printf("Found %d encrypted DBs\n", db_count);
    if (db_count == 0) {
        fprintf(stderr, "ERROR: no encrypted DBs found in %s\n", db_dir);
        return 1;
    }

    /* 打印收集到的 salt (用于调试) */
    for (int i = 0; i < db_count; i++) {
        printf("  %s -> salt=%s\n", g_db_names[i], g_db_salts[i]);
    }

    /* ── 4. 扫描进程内存, 搜索 x'<key><salt>' 模式 ── */
    key_entry_t keys[MAX_KEYS];
    int key_count = 0;
    mach_vm_address_t addr = 0;

    printf("Scanning memory...\n");
    while (1) {
        /* 遍历虚拟内存区域 */
        mach_vm_size_t size = 0;
        vm_region_basic_info_data_64_t info;
        mach_msg_type_number_t info_count = VM_REGION_BASIC_INFO_COUNT_64;
        mach_port_t obj_name;
        kr = mach_vm_region(task, &addr, &size, VM_REGION_BASIC_INFO_64,
                            (vm_region_info_t)&info, &info_count, &obj_name);
        if (kr != KERN_SUCCESS) break; /* 遍历结束 */
        if (size == 0) { addr++; continue; } /* 空区域跳过 */

        /* 只扫描可读可写的区域 (key 通常在这些区域) */
        if ((info.protection & (VM_PROT_READ | VM_PROT_WRITE)) ==
            (VM_PROT_READ | VM_PROT_WRITE) && size > HEX_PATTERN_LEN + 3) {

            mach_vm_address_t ca = addr; /* 当前块起始地址 */
            while (ca < addr + size) {
                mach_vm_size_t cs = addr + size - ca; /* 剩余大小 */
                if (cs > CHUNK_SIZE) cs = CHUNK_SIZE; /* 限制单次读取 2MB */

                vm_offset_t data;
                mach_msg_type_number_t dc;
                kr = mach_vm_read(task, ca, cs, &data, &dc);
                if (kr == KERN_SUCCESS) {
                    unsigned char *buf = (unsigned char *)data;

                    /* 搜索 x'<64hex_key><32hex_salt>' 模式 */
                    /* 总模式长度: x'(2) + 64(key) + 32(salt) + '(1) = 99 bytes */
                    /* HEX_PATTERN_LEN = 64 + 32 = 96 */
                    for (size_t i = 0; i + HEX_PATTERN_LEN + 3 < dc; i++) {
                        /* 检查 x' 前缀 */
                        if (buf[i] != 'x' || buf[i+1] != '\'') continue;

                        /* 检查后续 96 字符是否全是 hex */
                        int valid = 1;
                        for (int j = 0; j < HEX_PATTERN_LEN; j++) {
                            if (!is_hex_char(buf[i + 2 + j])) {
                                valid = 0;
                                break;
                            }
                        }
                        if (!valid) continue;

                        /* 检查结尾 ' */
                        if (buf[i + 2 + HEX_PATTERN_LEN] != '\'') continue;

                        /* 提取 key_hex + salt_hex */
                        char key_hex[65], salt_hex[33];
                        memcpy(key_hex, buf + i + 2, 64);      /* 前64hex=密钥 */
                        key_hex[64] = '\0';
                        memcpy(salt_hex, buf + i + 2 + 64, 32); /* 后32hex=salt */
                        salt_hex[32] = '\0';

                        /* 统一转小写 (便于比较) */
                        for (int j = 0; key_hex[j]; j++) {
                            if (key_hex[j] >= 'A' && key_hex[j] <= 'F')
                                key_hex[j] += 32;
                        }
                        for (int j = 0; salt_hex[j]; j++) {
                            if (salt_hex[j] >= 'A' && salt_hex[j] <= 'F')
                                salt_hex[j] += 32;
                        }

                        /* 去重 */
                        int dup = 0;
                        for (int k = 0; k < key_count; k++) {
                            if (strcmp(keys[k].key_hex, key_hex) == 0 &&
                                strcmp(keys[k].salt_hex, salt_hex) == 0) {
                                dup = 1;
                                break;
                            }
                        }
                        if (dup) continue;

                        /* 保存 */
                        if (key_count < MAX_KEYS) {
                            strcpy(keys[key_count].key_hex, key_hex);
                            strcpy(keys[key_count].salt_hex, salt_hex);
                            key_count++;
                        }
                    }
                    /* 释放读取的内存 */
                    mach_vm_deallocate(mach_task_self(), data, dc);
                }

                /* 前进 (重叠搜索, 避免跨块边界漏掉) */
                if (cs > HEX_PATTERN_LEN + 3) ca += cs - (HEX_PATTERN_LEN + 3);
                else ca += cs;
            }
        }
        addr += size; /* 移到下一区域 */
    }
    printf("Scanned memory, found %d unique (key,salt) pairs\n", key_count);

    /* ── 5. 将扫描到的 key+salt 与 DB salt 匹配 ── */
    const char *out_path = "mac_keys.json";
    FILE *fp = fopen(out_path, "w");
    if (!fp) {
        fprintf(stderr, "ERROR: cannot write %s\n", out_path);
        return 1;
    }

    fprintf(fp, "{\n");
    int first = 1, matched = 0;
    for (int i = 0; i < key_count; i++) {
        /* 在 DB salt 列表中查找匹配 */
        const char *db_name = NULL;
        for (int j = 0; j < db_count; j++) {
            if (strcmp(keys[i].salt_hex, g_db_salts[j]) == 0) {
                db_name = g_db_names[j];
                matched++;
                break;
            }
        }
        if (!db_name) continue; /* 未匹配到 DB, 跳过 */

        printf("  MATCH: %s -> key=%s\n", db_name, keys[i].key_hex);

        /* 输出 JSON: { "db_name": {"passphrase": "hex"} } */
        fprintf(fp, "%s  \"%s\": {\"passphrase\": \"%s\"}",
                first ? "" : ",\n", db_name, keys[i].key_hex);
        first = 0;
    }
    fprintf(fp, "\n}\n");
    fclose(fp);

    printf("\nMatched %d/%d keys, saved to %s\n", matched, key_count, out_path);
    return matched > 0 ? 0 : 2;
}
