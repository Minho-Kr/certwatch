[English](README.md) · [한국어](README.ko.md) · [日本語](README.ja.md) · [简体中文](README.zh-CN.md)

# certwatch — 再也不会被 TLS 证书突然过期打个措手不及

过期证书至今仍会让网站、API、楼宇管理系统界面和物联网网关停摆，而且往往发生在周末。certwatch 会连接你的服务器，即使证书链有问题也能完整读取证书，并清楚地告诉你哪里不对：剩余天数、是否受信任、名称是否匹配、TLS 版本和密钥信息。它通过 Nagios 风格的退出码和 JSON 接入任何监控系统，生成可放在任意位置的静态状态页，还能检查本地服务器和网关上的证书与密钥文件。它是用纯 Rust(rustls)编写的单个可执行文件，不需要 OpenSSL。

## 杀手级功能

- **主机清单文件 + 监控退出码。** 用 TOML、YAML 或纯文本文件管理所有主机，可为每台主机单独设置警告/严重天数，以及指定连接地址(适合检查负载均衡后面的某个后端，或只能通过 IP 访问的设备)。退出码与 Nagios 插件一致：0 OK / 1 WARNING / 2 CRITICAL / 3 UNKNOWN，`--json` 输出机器可读的结果。
- **静态状态页。** `certwatch report -o status.html` 生成一个独立的 HTML 页面，按到期时间由近到远排序，用绿/黄/红着色，并为每个问题写明原因。放到内网服务器上，用 cron 定时刷新即可。
- **本地文件与目录扫描。** `certwatch file /etc/ssl /opt/gateway/certs` 会找出 PEM 和 DER 格式的证书及私钥(PKCS#8、PKCS#1、SEC1)，报告到期情况，并核对每个私钥是否真的与其证书配对。非常适合无法通过 TLS 访问的本地服务器和物联网网关。

## 功能

- 遇到无效证书也不会失败：自定义的 rustls 验证器执行标准的 WebPKI 验证，记录结论(受信任、已过期、尚未生效、颁发者不受信任、已吊销、名称不匹配)，然后让握手继续完成。
- 每台主机显示：主题、SAN(DNS 和 IP)、颁发者、到期日期和剩余天数、证书链是否受信任、主机名是否匹配(正确处理通配符规则)、TLS 版本和密码套件、密钥类型和长度；`--chain` 列出链中的每张证书。
- 对比叶证书更早过期的中间证书、小于 2048 位的 RSA 密钥以及 SHA-1 签名发出警告。
- 信任操作系统的 CA 存储；用 `--ca internal-ca.pem` 添加内部 CA，或用 `--no-system-roots` 只信任你自己的 CA。
- 目标写法：`host`、`host:port`、`https://host/path`、`[IPv6]:port`，以及 `host:port@address`——连接指定地址，同时按名称 `host` 进行检查。
- 并行检查(`-j`)、连接超时(`-t`)、全局 `--warn` / `--crit` 阈值(默认 30 / 7 天)。

## 安装

```sh
cargo build --release
# 可执行文件：target/release/certwatch  (Windows 上为 target/release/certwatch.exe)
```

## 用法

```sh
certwatch example.com mail.example.com:993
certwatch -f hosts.toml --json
certwatch report -o /var/www/html/certs.html -f hosts.yaml
certwatch file /etc/ssl/private /opt/gateway/certs --warn 60
certwatch bms.site.local:8443@10.10.1.20 --ca site-ca.pem --chain
```

主机清单文件格式：

```toml
# hosts.toml
warn_days = 30
crit_days = 7

[[hosts]]
name = "example.com"

[[hosts]]
name = "bms.site.local"
port = 8443
address = "10.10.1.20"
warn_days = 60
```

```yaml
# hosts.yaml
crit_days: 10
hosts:
  - example.com
  - example.org:8443
  - name: nvr.site.local
    address: 192.168.10.5
    warn_days: 90
```

```text
# hosts.txt — 每行一个目标，warn= crit= address= 可选
example.com
bms.site.local:8443 warn=60 crit=14 address=10.10.1.20
```

示例输出(使用测试 CA 的本地演示服务器，可通过 `cargo run --example demo_server` 生成)：

```text
$ certwatch --ca ca.pem -f hosts.txt
CRIT  localhost:45913@127.0.0.1  (127.0.0.1:45913)
      subject:  CN=localhost
      SANs:     localhost, hmi.demo.local
      issuer:   CN=Demo Internal CA
      expires:  2026-12-15 (-3 days left)
      chain:    a certificate in the chain has expired   hostname: match
      TLS:      TLS 1.3 TLS13_AES_256_GCM_SHA384   key: EC P-256 256 bits
      ! expired 3 day(s) ago on 2026-12-15
WARN  localhost:42361@127.0.0.1  (127.0.0.1:42361)
      ...
      ! expires in 21 day(s) (warning ≤ 30)
OK    localhost:41415@127.0.0.1  (127.0.0.1:41415)
      ...
CRIT  localhost:40293@127.0.0.1  (127.0.0.1:40293)
      ...
      chain:    trusted   hostname: MISMATCH
      ! certificate does not cover localhost
Summary: 1 OK, 1 WARN, 2 CRIT
$ echo $?
2

$ certwatch file ./certs --warn 10 --crit 3
OK    ./certs/ec.crt#0  CN=ec.local
      expires 2028-01-22 (399 days left), EC P-256 256 bits, key: ./certs/ec.key ✓
WARN  ./certs/srv.crt#0  CN=gw.local
      expires 2026-12-23 (4 days left), RSA 2048 bits, key: ./certs/srv.key ✓
      ! expires in 4 day(s) (warning ≤ 10)
KEY   ./certs/ec.key  ECDSA SEC1 — matches ./certs/ec.crt#0
KEY   ./certs/srv.key  RSA PKCS#8 — matches ./certs/srv.crt#0
KEY   ./certs/srv1.key  RSA PKCS#1 — matches ./certs/srv.crt#0
Summary: 1 OK, 1 WARN, 0 CRIT
```

退出码：全部正常为 0，至少一个 WARNING 为 1，至少一个 CRITICAL 为 2(包括无法连接的主机和与证书不匹配的私钥)，参数错误或输入无法读取为 3。在 `file` 模式下，不含证书或私钥的文件计为 WARNING。

## 许可证

可任选 [Apache License 2.0](LICENSE-APACHE) 或 [MIT License](LICENSE-MIT) 使用。
