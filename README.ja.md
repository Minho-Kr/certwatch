[English](README.md) · [한국어](README.ko.md) · [日本語](README.ja.md) · [简体中文](README.zh-CN.md)

# certwatch — TLS 証明書の突然の期限切れをなくす

期限切れの証明書は、今でも Web サイト、API、ビル管理システムの画面、IoT ゲートウェイを止めてしまいます。たいてい週末に。certwatch はサーバーに接続し、チェーンが壊れていても証明書を最後まで読み取り、何が問題なのかを分かりやすく伝えます。残り日数、信頼できるか、名前が一致するか、TLS バージョンと鍵の情報まで。Nagios 形式の終了コードと JSON でどんな監視システムにも組み込め、どこにでも置ける静的なステータスページを生成し、オンプレミスのサーバーやゲートウェイに置かれた証明書・鍵ファイルもチェックします。純粋な Rust(rustls)製の単一バイナリで、OpenSSL は不要です。

## キラー機能

- **ホストファイル + 監視用終了コード。** 管理対象を TOML、YAML、プレーンテキストのファイルにまとめ、ホストごとに警告/危険の日数と接続先アドレスを指定できます(ロードバランサー配下の特定のバックエンドや、IP でしか届かない機器の確認に便利です)。終了コードは Nagios プラグインと同じ 0 OK / 1 WARNING / 2 CRITICAL / 3 UNKNOWN で、`--json` で機械可読な結果を出力します。
- **静的ステータスページ。** `certwatch report -o status.html` は、期限が近い順に並べ、緑/黄/赤で色分けした HTML ページを 1 つ書き出します。問題ごとに理由も表示されます。社内サーバーに置いて cron で更新するだけです。
- **ローカルのファイル・フォルダ検査。** `certwatch file /etc/ssl /opt/gateway/certs` は PEM と DER の証明書や秘密鍵(PKCS#8、PKCS#1、SEC1)を見つけて期限を報告し、各鍵が本当にその証明書と対になっているかを確認します。TLS で接続できないオンプレミスのサーバーや IoT ゲートウェイに最適です。

## 機能

- 無効な証明書でも失敗せずにチェーンを調べます。独自の rustls 検証器が通常の WebPKI 検証を実行し、その結果(信頼済み、期限切れ、まだ有効でない、信頼できない発行者、失効、名前の不一致)を記録したうえでハンドシェイクを完了させます。
- ホストごとの情報: サブジェクト、SAN(DNS と IP)、発行者、有効期限と残り日数、チェーンの信頼性、ホスト名の一致(ワイルドカードの規則を正しく適用)、TLS バージョンと暗号スイート、鍵の種類とサイズ。`--chain` でチェーン内のすべての証明書を表示します。
- リーフより先に期限が切れる中間証明書、2048 ビット未満の RSA 鍵、SHA-1 署名を警告します。
- OS の CA ストアを信頼します。社内 CA は `--ca internal-ca.pem` で追加でき、自分の CA だけを信頼するなら `--no-system-roots` を使います。
- 対象の書き方: `host`、`host:port`、`https://host/path`、`[IPv6]:port`、そして名前 `host` を検査しつつ特定のアドレスに接続する `host:port@address`。
- 並列チェック(`-j`)、接続タイムアウト(`-t`)、全体の `--warn` / `--crit` しきい値(既定 30 / 7 日)。

## インストール

```sh
cargo build --release
# バイナリ: target/release/certwatch  (Windows では target/release/certwatch.exe)
```

## 使い方

```sh
certwatch example.com mail.example.com:993
certwatch -f hosts.toml --json
certwatch report -o /var/www/html/certs.html -f hosts.yaml
certwatch file /etc/ssl/private /opt/gateway/certs --warn 60
certwatch bms.site.local:8443@10.10.1.20 --ca site-ca.pem --chain
```

ホストファイルの形式:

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
# hosts.txt — 1 行に 1 対象、warn= crit= address= は任意
example.com
bms.site.local:8443 warn=60 crit=14 address=10.10.1.20
```

出力例(テスト CA を使うローカルのデモサーバー。`cargo run --example demo_server` で作れます):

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

終了コード: すべて正常なら 0、WARNING が 1 つでもあれば 1、CRITICAL が 1 つでもあれば 2(接続できないホストや、証明書と一致しない鍵を含む)、引数の誤りや読み取れない入力は 3 です。`file` モードでは、証明書も鍵も含まないファイルは WARNING として扱います。

## ライセンス

[Apache License 2.0](LICENSE-APACHE) または [MIT License](LICENSE-MIT) のいずれかを選んで利用できます。
