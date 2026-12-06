# WOL (Wake-on-LAN) Backend & UDP Relay

외부에서 Wake-on-LAN(WOL) 매직 패킷을 안전하게 전송하는 Go 기반 **백엔드 HTTP API(`wol-backend`)**와 내부망 브로드캐스트용 **UDP 릴레이(`wol-relay`)**입니다.  
런타임 외부 의존성 없이 Go 표준 라이브러리만으로 작성되었으며, 단일 레포지토리에서 두 개의 경량 `distroless` 컨테이너 이미지를 빌드합니다.

👉 **라이브 웹 UI**: [https://iank.im/wol/](https://iank.im/wol/)

---

## 주요 특징

- **의존성 0개 & 경량 이미지**: Go 표준 라이브러리만 사용하며, `gcr.io/distroless/static-debian13:nonroot` 기반의 비root·무셸 이미지를 제공합니다.
- **기존 프론트엔드 100% 호환**: 경로 와일드카드 라우팅, `POST /api/v1/wol` JSON 응답 계약(`{"success":bool,"message":string}`), `GET` 바로가기 HTML 응답 및 `RateLimit-*` 헤더를 그대로 유지합니다.
- **보안 강화**:
  - 사설/루프백/링크로컬/멀티캐스트/예약 대역(IANA Special-Purpose IPv4) 차단 및 DNS 리바인딩(TOCTOU) 방지
  - 신뢰 프록시(`TRUSTED_PROXIES`) 기반 클라이언트 IP 판별
  - `html/template` 자동 이스케이프 및 Script SHA-256 해시 CSP 적용
  - HTTP 타임아웃/동시 처리 상한/단일 응답 불변성 보장 및 `SIGTERM` graceful shutdown
- **안전한 UDP 릴레이**:
  - 기본 수신 포트 `8009`(비root 실행 + 송신 포트 분리로 브로드캐스트 루프 구조적 차단), 필요 시 `RELAY_PORT`/`-p`로 포트 변경 지원
  - 엄격한 매직 패킷 검증(102바이트 표준 / 108바이트 SecureOn), 허용 MAC·출발지 CIDR 필터링, 자기 패킷 판별 및 MAC별/전체 속도 제한

---

## 아키텍처와 신뢰 경계

```mermaid
flowchart LR
    subgraph Internet["인터넷"]
        U["사용자 브라우저 / 바로가기"]
        CF["Cloudflare"]
    end
    subgraph Cloud["클라우드 VM (Docker)"]
        UP["cloudflared (172.16.0.0/12)"]
        NG["nginx :8080"]
        BE["wol-backend :3000"]
    end
    subgraph Home["집 (내부망)"]
        RT["공유기 (UDP 포트포워딩)"]
        RL["wol-relay (network_mode: host, :8009/udp)"]
        PC["대상 PC (전원 꺼짐)"]
    end
    U -->|"HTTPS GET/POST /api/v1/wol"| CF --> UP --> NG --> BE
    BE -->|"UDP 매직 패킷 → DDNS 공인 IP:(9 또는 8009)"| RT --> RL
    RL -->|"LAN 브로드캐스트 255.255.255.255:9"| PC
```

- **백엔드(`wol-backend`)**: 인터넷 공개 서비스 역할을 하며, 입력 검증·Rate Limit·금지 대역(사설 IP 등) 차단을 담당합니다.
- **릴레이(`wol-relay`)**: 내부망 입구에서 패킷 무결성·허용 MAC 목록(`RELAY_ALLOWED_MACS`)·루프 방지·전송량 제한을 적용한 뒤 LAN 브로드캐스트(`255.255.255.255:9`)로 전달합니다. Docker `bridge` 네트워크에서는 LAN 브로드캐스트가 전달되지 않으므로 릴레이는 반드시 `network_mode: host`(또는 호스트 직접 실행)로 동작해야 합니다.

---

## API 명세

리버스 프록시 설정과 무관하게 `/favicon.ico`, `/robots.txt`, `/apple-touch-icon*.png`(404 면제)과 루프백 `/healthz`(200 `ok`)를 제외한 모든 경로가 WOL 엔드포인트로 동작합니다.

### 1. `POST` (프론트엔드 및 시스템 연동용)

```http
POST /api/v1/wol
Content-Type: application/json

{
  "targetIp": "myhome.example.net",
  "macAddress": "AA:BB:CC:DD:EE:FF",
  "port": "9"
}
```

- `port`는 문자열(`"9"`, `"8009"`), 정수(`9`), 또는 생략/빈 값/`0`(기본 `9`)을 지원합니다.
- 모든 HTTP 상태 코드(400, 403, 405, 413, 415, 429, 5xx 포함)에서 항상 `application/json; charset=utf-8` 형식의 `{"success":bool,"message":string}`을 반환합니다.

### 2. `GET` (웹 브라우저 바로가기 및 단축어용)

```text
GET /api/v1/wol?ip=myhome.example.net&mac=AA-BB-CC-DD-EE-FF&port=8009
```

- 성공 시 `window.close(); history.back();` 스크립트가 포함된 HTML을, 오류 시 확인 버튼이 있는 HTML 카드를 반환합니다.
- 브라우저 프리페치 헤더(`Sec-Purpose: prefetch`, `Purpose: prefetch`, `X-Moz: prefetch`, `X-Purpose: preview`)가 포함된 `GET` 요청은 패킷을 보내지 않고 `503`(`Cache-Control: no-store`)으로 거부합니다.
- **설계상 한계**: 인증 없이 동작하는 `GET` 엔드포인트 특성상 링크 미리보기 봇이 바로가기 URL에 직접 요청을 보내면 패킷이 전송될 수 있습니다. `wol-relay`의 `RELAY_ALLOWED_MACS`로 대상 기기를 제한하고, 바로가기 URL을 메신저에 공유하지 않는 것을 권장합니다.

### 응답 상태 코드

| 상태 코드 | 의미 | 비고 |
|---|---|---|
| `200` | 매직 패킷 전송 완료 | `RateLimit-*` 헤더 포함 |
| `204` | `OPTIONS` 요청 | Rate Limit 미소모, `Allow: GET, POST, OPTIONS` |
| `400` | 파라미터 누락, MAC/포트/호스트 형식 오류, IPv6 리터럴, DNS 미존재 | `POST`는 잘못된 JSON 포함 |
| `403` | 금지 대역(사설·루프백·링크로컬 등) 대상 | `ALLOWED_TARGETS` 예외 외 거부 |
| `405` | `HEAD`, `PUT` 등 미지원 메서드 | `HEAD`는 패킷 전송 없이 405 |
| `413` | `POST` 요청 본문 8 KiB 초과 | |
| `415` | 미지원 `charset`(UTF-8 외) 또는 `Content-Encoding` | |
| `429` | 단기(기본 `1/1s`) 또는 장기(기본 `20/1h`) 한도 초과 | `Retry-After` 헤더 포함 |
| `500` / `502` / `503` | 전송 실패 / 일시적 DNS 실패 / 동시 처리 초과 또는 프리페치 거부 | 내부 에러 문자열 비노출 |

---

## 설정 레퍼런스

### 백엔드 (`wol-backend`) 환경변수

| 변수 | 기본값 | 설명 |
|---|---|---|
| `LISTEN_ADDR` | `:3000` | HTTP 리스닝 주소 (`host:port`) |
| `RATE_LIMIT_SHORT` | `1/1s` | 단기 제한 (`<횟수>/<기간>`) |
| `RATE_LIMIT_LONG` | `20/1h` | 장기 제한 (`<횟수>/<기간>`) |
| `RATE_LIMIT_MAX_KEYS` | `100000` | 메모리 키 상한 (초과 시 fail-closed) |
| `TRUST_PROXY_HOPS` | `1` | `CLIENT_IP_HEADER` 미설정 시 `X-Forwarded-For` 신뢰 홉 수 |
| `CLIENT_IP_HEADER` | *(비어 있음)* | 설정 시 해당 헤더에서 클라이언트 IP 추출 (예: `X-Real-IP`) |
| `TRUSTED_PROXIES` | `127.0.0.0/8,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7` | 프록시 헤더를 신뢰할 직접 피어 CIDR 목록 |
| `ALLOWED_TARGETS` | *(비어 있음)* | 금지 대역 중 예외 허용할 IPv4/CIDR 목록 |
| `DNS_TIMEOUT` | `2s` | DNS 조회 타임아웃 |
| `REQUEST_TIMEOUT` | `5s` | 전체 요청 처리 타임아웃 |
| `MAX_CONCURRENT` | `32` | 동시 WOL 전송 상한 |
| `WOL_PACKET_COUNT` | `3` | 요청당 UDP 패킷 전송 횟수 (`1~10`) |
| `WOL_PACKET_INTERVAL` | `100ms` | 패킷 전송 간격 |
| `LOG_FORMAT` | `text` | `text` \| `json` |
| `LOG_LEVEL` | `info` | `debug` \| `info` \| `warn` \| `error` |

서브커맨드: `serve`(기본), `healthcheck`, `version`

### 릴레이 (`wol-relay`) 환경변수 및 플래그

우선순위: **CLI 플래그 > 환경변수 > 기본값** (`--listen`과 `-p`/`--port` 또는 `RELAY_LISTEN`과 `RELAY_PORT` 동시 지정 시 설정 오류로 종료)

| 환경변수 | 플래그 | 기본값 | 설명 |
|---|---|---|---|
| `RELAY_PORT` | `-p`, `--port` | `8009` | 수신 UDP 포트 (`1~65535`) |
| `RELAY_LISTEN` | `--listen` | `:8009` | 수신 주소 (`host:port`) |
| `RELAY_BROADCAST_ADDR` | `--broadcast-addr` | `255.255.255.255` | 브로드캐스트 IPv4 주소 |
| `RELAY_BROADCAST_PORT` | `-b`, `--broadcast-port` | `9` | 브로드캐스트 UDP 포트 (`1~65535`) |
| `RELAY_INTERFACE` | `--interface` | *(비어 있음)* | 지정 시 해당 NIC의 directed broadcast 주소 자동 계산 |
| `RELAY_ALLOWED_MACS` | `--allowed-macs` | *(전체 허용 + WARN)* | 허용할 MAC 주소 목록 (쉼표 구분, **설정 강력 권장**) |
| `RELAY_ALLOWED_SOURCES` | `--allowed-sources` | *(전체 허용)* | 허용할 출발지 IP CIDR 목록 (백엔드 고정 IP 등) |
| `RELAY_MAC_BURST` | - | `3` | MAC별 허용 버스트 |
| `RELAY_MAC_REFILL` | - | `10s` | MAC별 토큰 1개 보충 주기 |
| `RELAY_GLOBAL_PPS` | - | `10` | 전체 초당 최대 전송 횟수 |
| `LOG_FORMAT`, `LOG_LEVEL` | - | `text`, `info` | 백엔드와 동일 |

---

## 배포 가이드

### 전체 준비 순서

1. **집 DDNS 설정**: 공유기 내장 DDNS 등을 활성화합니다 (예: `myhome.example.net`).
2. **집 내부망 릴레이 배포**: NAS, 라즈베리파이 등 상시 가동 기기에 [`deploy/relay.compose.yml`](deploy/relay.compose.yml) 또는 [`deploy/wol-relay.service`](deploy/wol-relay.service)로 `wol-relay`를 실행합니다.
3. **공유기 UDP 포트포워딩**:
   - **포트 변환 지원 공유기(권장)**: `UDP 외부 9 → 릴레이 기기 IP:8009` (프론트 포트는 기본 `9` 유지)
   - **포트 변환 미지원 공유기(권장)**: `UDP 외부 8009 → 릴레이 기기 IP:8009` (프론트/바로가기에 포트 `8009` 입력)
   - **외부/내부 포트 모두 9로 유지해야 하는 경우**: `UDP 9 → 9`, 릴레이에 `RELAY_PORT=9` 설정 및 `NET_BIND_SERVICE` 권한 부여
4. **대상 PC 설정**: BIOS/UEFI와 네트워크 어댑터(NIC) 속성에서 Wake-on-LAN을 활성화하고, Windows는 "빠른 시작 켜기"를 해제합니다.
5. **클라우드 백엔드 및 nginx 배포**: [`deploy/nginx.conf.example`](deploy/nginx.conf.example)을 참고해 nginx 설정을 반영한 뒤 [`deploy/backend.compose.yml`](deploy/backend.compose.yml)로 기동합니다.

### 클라우드 백엔드와 nginx 주의사항

- `http` 블록의 `proxy_intercept_errors on;` 설정이 WOL 경로로 상속되면, 백엔드가 반환한 `403`/`500`/`502`/`503` JSON 응답이 nginx HTML 에러 페이지로 덮어써져 프론트엔드가 파싱에 실패합니다.
- `location /api/v1/wol` 블록에는 **반드시 `proxy_intercept_errors off;`** 를 추가해야 합니다.

```nginx
location /api/v1/wol {
    proxy_intercept_errors off;
    proxy_pass http://wol-backend:3000;
}
```

### 백엔드를 집 내부망으로 옮기는 경우

- 공유기가 **NAT 루프백(헤어핀 NAT)**을 지원하면 클라우드와 동일한 설정으로 DDNS 주소를 그대로 사용할 수 있습니다.
- 공유기가 NAT 루프백을 지원하지 않는 경우에만 `ALLOWED_TARGETS=<릴레이 사설 IP>/32`를 추가하고, 프론트엔드에 릴레이 사설 IP와 수신 포트(`8009` 또는 `9`)를 입력하세요.

### 기존 `relay.py`에서 이주 및 롤백

- **이주**: 기존 `relay.py`는 기본 포트가 `9`였으나 `wol-relay`는 `8009`입니다. `-p 9`와 `CAP_NET_BIND_SERVICE`로 기존 포트 `9`를 유지하거나, 공유기 포워딩을 `9 → 8009`로 변경해 비root로 전환할 수 있습니다.
- **롤백**: 백엔드는 기존 레거시 이미지(`ghcr.io/iankvw/wol-backend:latest`)가 그대로 유지되므로 Compose의 `image:`만 되돌리면 즉시 복구됩니다. 릴레이는 기존 `relay.py` 프로세스를 재기동하면 됩니다.

---

## 개발 및 검증

```bash
make build   # bin/wol-backend, bin/wol-relay 빌드
make lint    # gofmt, go vet, staticcheck
make test    # 전체 단위/회귀/호환성 테스트 (-race)
make vuln    # govulncheck
make fuzz    # magic, netguard 퍼즈 테스트 (각 20초)
./scripts/compat-check.sh http://127.0.0.1:3000/api/v1/wol
```
