# CIU Tools — Documentation / 说明文档

---

# English

## Overview

A small, dependency-free Python toolkit that removes the CloudInject
verification shell from an APK you own and re-signs it, plus a pure-Python
mobile APK signing toolchain. Typical use: you shipped your own app with
CloudInject verification, the original unprotected package is lost, and you
need a clean, installable build back.

All comments and docstrings have been stripped from the code in this package
(see "Comment removal" below). Behavior is unchanged.

## Layout

| File | Purpose |
| --- | --- |
| `axml.py` | Binary `AndroidManifest.xml` (AXML) parser/editor: string pool, chunk iteration, attribute listing and deletion. |
| `ciu_strip.py` | CLI that strips the CloudInject shell from an APK and re-signs it. |
| `ciu_server.py` | HTTP service wrapping `ciu_strip.py` (upload page + `POST /strip`), stdlib only. |
| `deploy.sh` | One-shot deployment on Ubuntu/Debian: installs dependencies, copies the tools to `/opt/ciu_tools`, creates/reuses the keystore, registers a systemd service. |
| `kova.jks` | Keystore used for re-signing (PKCS#12 format). **Sensitive — keep private.** |
| `手机端签名工具/sign_apk.py` | Pure-Python APK signer: zipalign (`-p 4`) + APK Signature Scheme v2, no Java/apksigner needed. |
| `手机端签名工具/jar_sign.py` | Pure-Python APK v1 (JAR) signing. |
| `手机端签名工具/pkcs12.py` | Pure-Python PKCS#12 reader: extracts the RSA private key and certificate from a keytool-generated `.jks`. |
| `手机端签名工具/pyaes/` | Third-party pure-Python AES implementation (MIT, © Richard Moore), used by `pkcs12.py` for AES-CBC. |

## How `ciu_strip.py` works

1. Parses the binary `AndroidManifest.xml` and deletes the shell class from
   `<application android:name="...">`, falling back to the system default
   `Application`.
2. Scans `assets/` and drops CloudInject plugin packages (an entry is treated
   as a plugin when it is a zip whose inner manifest contains `cloudinject`
   markers, checked both as raw bytes and through the AXML string pool).
3. Repacks the APK, preserving each entry's compression method and timestamp.
4. Runs `zipalign -p 4` and re-signs with `apksigner` (v1 + v2 + v3).

## Requirements

- Python 3
- For the CLI/server path: `zipalign` and `apksigner` (Android SDK build
  tools) and a JRE. The pure-Python signers under `手机端签名工具/` need
  neither.

## Usage

Command line:

```bash
python3 ciu_strip.py in.apk out.apk [--ks key.jks --ks-pass p --alias a --key-pass p] \
                                   [--no-sign] [--keep-assets] [--app-name <shell class>]
```

HTTP service:

```bash
python3 ciu_server.py
# GET  /        upload page
# POST /strip   body = raw APK bytes, returns the stripped, signed APK
#               auth: header  X-Token: <CIU_TOKEN>   or   ?token=<CIU_TOKEN>
```

| Environment variable | Default | Meaning |
| --- | --- | --- |
| `CIU_TOKEN` | `kova` | Access token for the service |
| `CIU_PORT` | `8792` | Listen port |
| `CIU_BIND` | `0.0.0.0` | Bind address |
| `CIU_KS` | `./kova.jks` | Keystore path |
| `CIU_KS_PASS` | `kovapad` | Keystore password |
| `CIU_ALIAS` | `kovapad` | Key alias |
| `CIU_WORK` | `/tmp/ciu_work` | Temp working directory |
| `CIU_MAX_MB` | `300` | Max request body size (MB) |

Deployment: `sh deploy.sh [port]`

Mobile signing tools (no Java required):

```bash
python3 sign_apk.py in.apk out.apk [keystore] [storepass]   # align + v2 sign
python3 jar_sign.py in.apk out.apk keystore storepass        # v1 (JAR) sign
```

## Comment removal

Removed from every `.py` / `.sh` file in this package:

- all `#` comments (full-line and trailing) and shell comments;
- all module / class / function docstrings;
- all `__pycache__` directories and `.pyc` files.

Kept, because they are functional or legally required:

- `#!` shebang lines and `# -*- coding: utf-8 -*-` declarations;
- the MIT license header in `pyaes/` (third-party code; the license requires
  the notice to be retained);
- string literals that merely look like comments/docstrings, e.g. the HTML
  page stored in `PAGE` inside `ciu_server.py` (that is code, not a comment).

Every file was re-parsed and byte-compiled after stripping, and the CLI entry
points were smoke-tested against the originals.

## Security notes

- Change `CIU_TOKEN` and the keystore passwords before exposing the service;
  the defaults above are visible to anyone who has seen the source.
- `kova.jks` plus its password is your signing identity. Anyone holding both
  can sign APKs as you. Do not redistribute this package as-is.

---

# 中文

## 概述

一套零第三方依赖的 Python 小工具：把你第三方软件上的 CloudInject 验证壳
从 APK 中去除并重新签名，外加一套纯 Python 的手机端 APK 签名工具链。
典型场景：应用上了 CloudInject 验证
需要拿回一个干净、可直接使用的安装包。

本包中的代码已删除全部注释与文档字符串（见下文「注释删除说明」），
行为与原版一致。

## 目录结构

| 文件 | 作用 |
| --- | --- |
| `axml.py` | 二进制 `AndroidManifest.xml`（AXML）解析/编辑器：字符串池、chunk 遍历、属性列举与删除。 |
| `ciu_strip.py` | 命令行工具：去除 APK 的 CloudInject 壳并重签。 |
| `ciu_server.py` | 把 `ciu_strip.py` 包成 HTTP 服务（上传页 + `POST /strip`），纯标准库。 |
| `deploy.sh` | Ubuntu/Debian 一键部署：装依赖、拷贝工具到 `/opt/ciu_tools`、生成/复用 keystore、注册 systemd 服务。 |
| `kova.jks` | 重签用的 keystore（PKCS#12 格式）。**敏感文件，勿外传。** |
| `手机端签名工具/sign_apk.py` | 纯 Python APK 签名器：zipalign（`-p 4`）+ APK 签名方案 v2，不依赖 Java/apksigner。 |
| `手机端签名工具/jar_sign.py` | 纯 Python 的 APK v1（JAR）签名。 |
| `手机端签名工具/pkcs12.py` | 纯 Python PKCS#12 读取器：从 keytool 生成的 `.jks` 中取 RSA 私钥与证书。 |
| `手机端签名工具/pyaes/` | 第三方纯 Python AES 实现（MIT 协议，© Richard Moore），供 `pkcs12.py` 做 AES-CBC 解密。 |

## `ciu_strip.py` 的处理流程

1. 解析二进制 `AndroidManifest.xml`，删掉 `<application android:name="壳类">`，
   回到系统默认 Application。
2. 扫描 `assets/`，删除云注入插件包（判定方式：条目是 zip 且其内层
   Manifest 含 `cloudinject` 特征，同时做原始字节匹配和 AXML 字符串池匹配）。
3. 重打包，保持每个条目的压缩方式与时间戳。
4. 执行 `zipalign -p 4`，再用 `apksigner` 重签（v1+v2+v3）。

## 环境要求

- Python 3
- 命令行/服务方式需要：`zipalign`、`apksigner`（Android SDK build tools）
  和 JRE。`手机端签名工具/` 下的纯 Python 签名器两者都不需要。

## 用法

命令行：

```bash
python3 ciu_strip.py in.apk out.apk [--ks key.jks --ks-pass p --alias a --key-pass p] \
                                   [--no-sign] [--keep-assets] [--app-name 指定壳类名]
```

HTTP 服务：

```bash
python3 ciu_server.py
# GET  /        上传页面
# POST /strip   body = APK 原始字节，返回去壳签名后的 APK
#               鉴权：请求头  X-Token: <CIU_TOKEN>   或   ?token=<CIU_TOKEN>
```

| 环境变量 | 默认值 | 说明 |
| --- | --- | --- |
| `CIU_TOKEN` | `kova` | 服务访问口令 |
| `CIU_PORT` | `8792` | 监听端口 |
| `CIU_BIND` | `0.0.0.0` | 绑定地址 |
| `CIU_KS` | `./kova.jks` | keystore 路径 |
| `CIU_KS_PASS` | `kovapad` | keystore 口令 |
| `CIU_ALIAS` | `kovapad` | 别名 |
| `CIU_WORK` | `/tmp/ciu_work` | 临时目录 |
| `CIU_MAX_MB` | `300` | 请求体上限（MB） |

部署：`sh deploy.sh [监听端口]`

手机端签名工具（不需要 Java）：

```bash
python3 sign_apk.py in.apk out.apk [keystore] [storepass]   # 对齐 + v2 签名
python3 jar_sign.py in.apk out.apk keystore storepass        # v1（JAR）签名
```

## 注释删除说明

本包内所有 `.py` / `.sh` 文件已删除：

- 全部 `#` 注释（整行注释与行尾注释）和 shell 注释；
- 全部模块 / 类 / 函数的文档字符串（docstring）；
- 全部 `__pycache__` 目录与 `.pyc` 文件。

以下内容予以保留，因为它们是功能性的或法律上必须保留的：

- `#!` shebang 行与 `# -*- coding: utf-8 -*-` 编码声明；
- `pyaes/` 中的 MIT 许可证头（第三方代码，许可证要求保留版权声明）；
- 长得像注释/文档字符串、实际是代码的字符串字面量，例如 `ciu_server.py`
  中存放在 `PAGE` 里的 HTML 页面（那是代码，不是注释）。

删除后所有文件都重新做过语法解析与字节码编译校验，
命令行入口也与原版做过冒烟对比，行为一致。

## 安全提醒

- 服务对外前务必修改 `CIU_TOKEN` 和 keystore 口令；上面的默认值
  任何看过源码的人都知道。
- `kova.jks` 加上口令就是你的签名身份，谁同时拿到这两样，
  谁就能以你的名义签 APK。这个包不要原样外传。
