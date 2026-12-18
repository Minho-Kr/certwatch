# Monetization — certwatch

## English

**Who pays:** small IT teams and MSPs that look after many customer sites, system integrators who install building-management, CCTV and IoT gateways with HTTPS front ends (often with internal or self-signed CAs), and DevOps teams that want a tiny, dependency-free check they can drop into existing monitoring.

**Model:** free CLI (server checks, hosts file, exit codes, JSON, status page, file scan). A paid **certwatch Pro** as a one-time license (e.g. Gumroad or itch.io), plus a per-site or per-seat license for MSPs. Optional sponsorship (GitHub Sponsors) for the free CLI.

**Suggested price:** around USD 19–39 one-time for Pro; MSP licenses priced per managed site. This is a starting point to test, not a researched number.

**Pro ideas:**
1. **Notifications and history:** e-mail, Slack/Teams and webhook alerts at 30/14/7/1 days, with a history of every certificate seen per host (catch unexpected certificate changes).
2. **Discovery:** scan a subnet or a list of ports for TLS services and add them to the hosts file automatically — useful on sites full of unknown gateways and controllers.
3. **Tray / service app:** a background service with a small dashboard and multi-site status page, branded for MSPs.

**To do before launch (your steps):**
- [ ] Run it against real public and internal servers. In the build sandbox there was no direct internet access, so it was only tested against local TLS servers with generated certificates.
- [ ] Test on Windows and macOS (system trust store loading uses rustls-native-certs; only Linux was run).
- [ ] Check the license terms of every dependency (`cargo tree`). Today they are MIT, Apache-2.0, ISC, BSD-3-Clause and Unicode-3.0 (ring is Apache-2.0 AND ISC). Note that serde_yaml is marked deprecated by its author; consider replacing it later.
- [ ] Decide price and store; check the store's current fees yourself.
- [ ] Code-sign the Windows and macOS binaries.
- [ ] Write a short EULA for the Pro build.

## 한국어

**누가 돈을 내나요:** 여러 고객 현장을 관리하는 소규모 IT 팀과 MSP, HTTPS 화면이 있는 빌딩 관리·CCTV·IoT 게이트웨이를 설치하는 시스템 통합 업체(사내 CA나 자체 서명 인증서를 쓰는 경우가 많아요), 그리고 기존 모니터링에 바로 넣을 수 있는 작고 의존성 없는 점검 도구가 필요한 DevOps 팀이에요.

**모델:** 무료 CLI(서버 점검, 호스트 파일, 종료 코드, JSON, 상태 페이지, 파일 검사). 유료 **certwatch Pro**는 일회성 라이선스(예: Gumroad, itch.io)로 판매하고, MSP에는 현장별 또는 좌석별 라이선스를 제공해요. 무료 CLI를 위한 후원(GitHub Sponsors)도 선택 사항이에요.

**제안 가격:** Pro는 일회성 약 19–39달러, MSP 라이선스는 관리 현장 수에 따라 가격을 매겨요. 조사한 숫자가 아니라 시험해 볼 출발점이에요.

**Pro 아이디어:**
1. **알림과 기록:** 만료 30/14/7/1일 전에 이메일, Slack/Teams, 웹훅으로 알리고, 호스트별로 지금까지 본 인증서를 모두 기록해요(예상치 못한 인증서 교체도 잡아내요).
2. **자동 탐색:** 서브넷이나 포트 목록에서 TLS 서비스를 찾아 호스트 파일에 자동으로 추가해요. 정체 모를 게이트웨이와 컨트롤러가 많은 현장에서 유용해요.
3. **트레이/서비스 앱:** 작은 대시보드와 여러 현장을 묶은 상태 페이지를 갖춘 백그라운드 서비스, MSP 브랜드 적용 가능.

**출시 전에 할 일(직접 하실 일):**
- [ ] 실제 공용 서버와 사내 서버에 돌려 보세요. 빌드 샌드박스에서는 인터넷에 직접 접속할 수 없어서, 생성한 인증서를 쓰는 로컬 TLS 서버로만 테스트했어요.
- [ ] Windows와 macOS에서 테스트해 주세요(시스템 신뢰 저장소는 rustls-native-certs로 읽어요. 지금까지는 Linux에서만 실행했어요).
- [ ] 모든 의존성의 라이선스를 확인해 주세요(`cargo tree`). 현재 MIT, Apache-2.0, ISC, BSD-3-Clause, Unicode-3.0이에요(ring은 Apache-2.0 AND ISC). serde_yaml은 작성자가 지원 중단(deprecated)으로 표시했으니 나중에 교체를 고려해 주세요.
- [ ] 가격과 판매처를 정하고, 판매처의 현재 수수료는 직접 확인해 주세요.
- [ ] Windows와 macOS 실행 파일에 코드 서명을 해 주세요.
- [ ] Pro 버전용 짧은 EULA를 작성해 주세요.
