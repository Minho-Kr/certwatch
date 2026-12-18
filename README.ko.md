[English](README.md) · [한국어](README.ko.md) · [日本語](README.ja.md) · [简体中文](README.zh-CN.md)

# certwatch — TLS 인증서가 갑자기 만료되는 일이 없게 해 줘요

만료된 인증서는 지금도 웹사이트, API, 빌딩 관리 시스템 화면, IoT 게이트웨이를 멈추게 해요. 대개 주말에요. certwatch는 서버에 접속해서 인증서 체인이 깨져 있어도 끝까지 읽어 오고, 무엇이 문제인지 알기 쉽게 알려 줘요. 남은 일수, 신뢰 여부, 이름 일치 여부, TLS 버전과 키 정보까지요. Nagios 방식의 종료 코드와 JSON으로 어떤 모니터링 시스템에도 연결할 수 있고, 어디에나 올릴 수 있는 정적 상태 페이지를 만들고, 현장 서버와 게이트웨이에 놓인 인증서·키 파일도 점검해요. 순수 Rust(rustls)로 만든 실행 파일 하나라서 OpenSSL이 필요 없어요.

## 핵심 기능

- **호스트 파일 + 모니터링 종료 코드.** 관리할 서버 목록을 TOML, YAML, 일반 텍스트 파일로 두고, 호스트마다 경고/위험 기준 일수와 접속 주소를 따로 지정할 수 있어요(로드 밸런서 뒤의 특정 백엔드나 IP로만 접근되는 장비를 점검할 때 유용해요). 종료 코드는 Nagios 플러그인처럼 0 OK / 1 WARNING / 2 CRITICAL / 3 UNKNOWN이고, `--json`으로 기계가 읽기 쉬운 결과를 받을 수 있어요.
- **정적 상태 페이지.** `certwatch report -o status.html`은 만료가 가까운 순으로 정렬하고 초록/주황/빨강으로 색을 입힌 HTML 페이지 하나를 만들어요. 문제마다 이유도 적혀 있어요. 사내 서버에 올려 두고 cron으로 갱신하면 돼요.
- **로컬 파일·폴더 검사.** `certwatch file /etc/ssl /opt/gateway/certs`는 PEM, DER 인증서와 개인 키(PKCS#8, PKCS#1, SEC1)를 찾아 만료를 알려 주고, 각 키가 정말 그 인증서의 짝인지 확인해요. TLS로 접속할 수 없는 현장 서버와 IoT 게이트웨이에 딱 맞아요.

## 기능

- 잘못된 인증서에서도 실패하지 않고 체인을 살펴봐요. 직접 만든 rustls 검증기가 일반 WebPKI 검증을 실행해서 결과(신뢰됨, 만료됨, 아직 유효하지 않음, 신뢰할 수 없는 발급자, 폐기됨, 이름 불일치)를 기록하고 핸드셰이크는 끝까지 진행해요.
- 호스트별 정보: 주체, SAN(DNS와 IP), 발급자, 만료일과 남은 일수, 체인 신뢰 여부, 호스트 이름 일치(와일드카드 규칙을 올바르게 적용), TLS 버전과 암호 스위트, 키 종류와 크기. `--chain`은 체인의 모든 인증서를 보여 줘요.
- 리프보다 먼저 만료되는 중간 인증서, 2048비트 미만 RSA 키, SHA-1 서명을 경고해요.
- 운영체제의 CA 저장소를 신뢰해요. 사내 CA는 `--ca internal-ca.pem`으로 추가하고, 내 CA만 신뢰하려면 `--no-system-roots`를 쓰면 돼요.
- 대상 형식: `host`, `host:port`, `https://host/path`, `[IPv6]:port`, 그리고 이름 `host`를 검사하면서 특정 주소로 접속하는 `host:port@address`.
- 병렬 점검(`-j`), 접속 타임아웃(`-t`), 전체 `--warn` / `--crit` 기준(기본 30 / 7일).

## 설치

```sh
cargo build --release
# 실행 파일: target/release/certwatch  (Windows는 target/release/certwatch.exe)
```

## 사용법

```sh
certwatch example.com mail.example.com:993
certwatch -f hosts.toml --json
certwatch report -o /var/www/html/certs.html -f hosts.yaml
certwatch file /etc/ssl/private /opt/gateway/certs --warn 60
certwatch bms.site.local:8443@10.10.1.20 --ca site-ca.pem --chain
```

호스트 파일 형식:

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
# hosts.txt — 한 줄에 대상 하나, warn= crit= address= 는 선택
example.com
bms.site.local:8443 warn=60 crit=14 address=10.10.1.20
```

출력 예시(테스트 CA를 쓰는 로컬 데모 서버, `cargo run --example demo_server`로 만들 수 있어요):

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

종료 코드: 모두 정상이면 0, WARNING이 하나라도 있으면 1, CRITICAL이 하나라도 있으면 2(접속할 수 없는 호스트와 인증서에 맞지 않는 키 포함), 잘못된 인수나 읽을 수 없는 입력은 3이에요. `file` 모드에서 인증서나 키가 없는 파일은 WARNING으로 쳐요.

## 라이선스

[Apache License 2.0](LICENSE-APACHE)과 [MIT 라이선스](LICENSE-MIT) 중 원하는 쪽을 골라 쓸 수 있어요.
