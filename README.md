# sealed-relay

Sealed notes (HKDF + AES-256-GCM) passed through a small in-memory relay that cannot read them, with Python and Swift implementations checked against shared test vectors.
Extracted from a personal phone-to-PC remote-control app so it can be tested on its own. It has not been security-audited.

AI 코딩 도구(Claude, Codex)와 함께 만들었습니다.

## 무엇을, 왜

아이폰 앱이 집 PC에 짧은 명령을 보낼 때 쓰던 통신 부분만 떼어 낸 저장소입니다.
PC가 인터넷에서 직접 연결을 받지 않도록 중간에 중계 서버를 두되, 중계 서버가 내용을 읽거나 지어내지 못하게 하는 것이 목적입니다.

- `python/` : 열쇠 나누기·봉하기·풀기(`wire.py`), 시각·nonce 확인(`envelope.py`), 메모리만 쓰는 중계 서버(`relay.py`). 표준 라이브러리와 `cryptography`만 씁니다.
- `swift/` : 같은 규칙의 Swift Package. Apple 기기에서는 CryptoKit, 그 밖에서는 swift-crypto를 씁니다. 열쇠·봉하기·풀기·보내는 쪽 봉투까지이고, 받는 쪽 검사(`Receiver`)와 중계 서버는 파이썬에만 있습니다.
- `vectors/vectors.json` : 가짜 비밀과 고정 nonce로 만든 정답 묶음. 파이썬과 Swift가 같은 파일을 읽어 같은 결과가 나오는지 확인합니다.

앱마다 달라지는 이름(용도 문자열 접두어, HKDF salt, 연결 코드 접두어)은 `Profile`로 밖에서 넘깁니다.

## 흐름

```mermaid
flowchart TB
    C["보내는 쪽 (client)<br/>비밀값 → token, seal 열쇠"] -->|"POST /v1/call<br/>Bearer token + 봉한 쪽지"| R["중계 서버 (메모리만)<br/>token의 SHA-256만 저장"]
    R -->|"/v1/next 요청에 대한 답으로 건넴"| H["받는 쪽 (home)<br/>Receiver: 열쇠·시각·nonce 확인"]
    H -->|"POST /v1/reply<br/>봉한 답"| R
    R -->|"같은 요청의 응답"| C
```

받는 쪽이 `/v1/next`로 쪽지를 가져가고(최대 `hold`초 기다림), 처리한 뒤 `/v1/reply`로 답을 올립니다. 보내는 쪽의 `/v1/call`은 그 답이 올 때까지(`answer`초) 열려 있습니다.
받는 쪽이 가져가지 않은 쪽지는 버려지므로, 나중에 뒤늦게 실행되는 일이 없습니다.
받는 쪽이 보내는 쪽에게 먼저 요청을 올리는 길(`/v1/ask` → 보내는 쪽의 `/v1/pending`)도 있고, 봉한 채로 메모리에 최대 `ask_life`초만 들고 있습니다.

## 쪽지 형식

비밀값 32바이트 하나에서 HKDF-SHA256(salt=`Profile.salt`)으로 두 값을 뽑습니다.

| 이름 | info | 쓰임 |
|---|---|---|
| token | `token` | 중계에 보이는 이름표(43글자). 중계는 SHA-256만 저장 |
| seal | `seal` | AES-256-GCM 열쇠. 중계에는 가지 않음 |

쪽지 = `base64(nonce 12바이트 + 암호문 + tag 16바이트)`. 용도 문자열(`about`)은 GCM의 추가 인증 데이터로 들어갑니다.

| 쪽지 | about | 안에 들어가는 JSON |
|---|---|---|
| 요청 | `<app>:req` | 보내는 내용 + `ts`(초), `nonce`(8~64글자) |
| 답 | `<app>:res:<요청의 nonce>` | 자유 |
| 올린 요청 | `<app>:ask:<요청 번호>` | 자유 |

## 지키는 것

- 중계는 내용을 읽을 수 없고, 열쇠 없이 쪽지를 만들거나 바꿀 수 없습니다. 바뀐 쪽지는 풀리지 않습니다.
- 용도 바꿔치기 거절: 요청을 답으로, 한 요청의 답을 다른 요청의 답으로 풀 수 없습니다(`about`이 다르면 인증 실패).
- 받는 쪽은 같은 nonce 재전송, `max_age`초(기본 30)보다 오래되거나 먼 미래의 쪽지, 모르는 보낸 이의 쪽지를 거절합니다(`Refused`의 이유: `replay`, `stale`, `unknown_sender`, `broken`, `malformed`).
- 중계는 디스크에 쓰지 않고, 큰 요청을 거짓으로 주장해도 매이지 않습니다. 크기 제한(기본 16KB) 초과는 거절 답을 먼저 보내고, 남은 내용을 최대 1초·64KB만 읽고 끊습니다(`Handler.refuse`). 먼저 끊으면 보낸 쪽이 거절 답 대신 연결 오류를 보고, 한없이 읽으면 크기만 속인 요청에 스레드가 묶이기 때문입니다.
- 모르는 보낸 이는 중계 단계에서 거절하고, 받는 쪽을 가장하는 요청도 거절합니다.

## 지키지 못하는 것

- 누가 언제 얼마나 자주 보내는지(이름표의 해시, 시각, 크기)는 중계에 보입니다.
- 중계가 쪽지를 버리거나 늦추는 것은 막지 못합니다. 막는 것은 위조뿐입니다.
- 받는 쪽이 먼저 올린 요청(`/v1/ask`)에는 시각·재전송 검사가 없습니다. 중계가 같은 것을 다시 건네도 풀리므로, 보내는 쪽 앱이 처리한 요청 번호를 기억해야 합니다.
- 비밀값이 새면 끝입니다. 비밀값 교체, 순방향 비밀성(forward secrecy)은 없습니다.
- 두 기기의 시계가 어긋나면 정상 쪽지도 거절됩니다. nonce 기록은 받는 쪽 메모리에만 있어서, 프로그램을 다시 켜면 켜지기 전에 쓴 쪽지는 모두 거절합니다. 그 순간에 보낸 정상 쪽지는 다시 보내야 합니다.
- 중계는 평문 HTTP를 127.0.0.1에서 받습니다. 인터넷에 내놓으려면 앞에 TLS를 붙이세요. token은 요청마다 헤더로 가므로 TLS 없이는 도청자가 알 수 있습니다(내용은 여전히 봉해져 있음).
- 중계는 프로세스 하나, 받는 쪽은 하나만 지원합니다. 부하·남용 방어는 큐 길이와 크기 제한뿐입니다.
- 외부 보안 감사를 받지 않았습니다. 실제 서비스에 쓰기 전에 직접 검토하세요.

## 쓰는 예

```python
from sealed_relay import Keys, Profile, Receiver, Sender

profile = Profile(app="demo1", salt=b"my-app-salt", code_prefix="DEMO1")
phone = Keys(secret, profile)                       # secret: 32 bytes shared once, e.g. via a pairing code
home = Receiver(profile, {phone.hash: phone})       # receiving side knows which senders exist

nonce, sealed = Sender(phone).request({"op": "ping"})   # POST this to /v1/call with "Bearer " + phone.token
request = home.open(phone.hash, sealed)                 # raises Refused on replay, stale, unknown sender, ...
answer = Sender(phone).read_reply(nonce, request.reply({"ok": True}))
```

중계 서버: `python -m sealed_relay.relay --port 19321 --config relay.json` (`relay.json`은 `{"home_sha256": "<받는 쪽 token의 SHA-256 16진수 64자>"}`).

## 테스트

```
cd python
pip install cryptography
python -m unittest discover -s tests -v

cd swift
swift test                                  # vectors/vectors.json을 읽어 파이썬과 대조
```

- 시간이 걸리는 테스트(보관 시간 지남, 오래된 쪽지)는 시계를 넣어 줄 수 있게 해서 기다리지 않습니다(`Hub(clock=...)`, `Receiver(clock=...)`). 실제로 기다리는 것은 몇 백 밀리초짜리 기다림(답 없음, 긴 기다림)뿐이고 `Limits`로 줄여 씁니다.
- nonce를 고정하는 길은 라이브러리의 공개 API에 없습니다. 파이썬은 `tests/support.py`, Swift는 `@testable import`로만 닿는 internal 함수입니다.
- 정답 묶음을 다시 만들려면 `python tools/make_vectors.py`.
- Mac이 없을 때는 직접 쓰는 리눅스 서버의 Docker로 Swift를 돌려 볼 수 있습니다: `bash tools/swift_check.sh <ssh 호스트>` (서버에 `swift:6.0` 이미지와 `sudo docker` 필요).
- CI(`.github/workflows/ci.yml`): 파이썬은 ubuntu·windows, Swift는 macos·ubuntu. 비밀값은 쓰지 않습니다.

## 라이선스

MIT
