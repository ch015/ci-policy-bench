# 경고 판정 가이드 (G3, DESIGN §6.3)

> **상태: 도구와 절차만 있다. 판정(레이블)은 아직 하나도 하지 않았다.** 이 저장소에는 사람 판정 결과가 없고, 그래서 Block Precision·FBR·FB/100·P̂·eFPR은 아직 계산되지 않는다. 판정은 사람이 해야 하며 이 프로젝트의 코드나 모델이 대신하지 않는다.

## 1. 무엇을 판정하는가

판정 단위는 경고 하나다. 정책 단위로 판정하지 않는다. 정책별 지표는 판정된 경고 레이블에서 계산한다(DESIGN §6.3-2). 판정 풀은 두 가지다.

- **PR 재생(E3)의 신규 경고**: FBR, Block Precision용. `cpb triage sample <replay 실행 디렉터리>`
- **E1의 V⁺ 잔존 경고**(v0.3): 수정 후 버전에서, 수정 위치(L⁺)에, CVE의 CWE 계열로, 수정 전 버전에서도 위치가 맞았던 규칙이 내는 경고. 고친 코드에 대한 오탐이거나 불완전한 수정의 신호라서 실제 코드 정밀도 P̂와 eFPR 추정에 쓴다(DESIGN §6.3, §7.2). `cpb triage sample <recall 실행 디렉터리>`, 항목 키는 `<CVE>@V+`.

| 레이블 | 뜻 | 예 |
|---|---|---|
| `TP-sec` | 실제로 악용 가능하거나 보안 결함으로 볼 만하다 | 사용자 입력이 정제 없이 셸 명령, SQL, HTML 출력, 역직렬화에 닿는다 |
| `FP` | 규칙이 가정한 조건이 성립하지 않는다 | 입력이 이미 정제·고정되어 있다, 도달할 수 없는 코드다, 테스트·예제 코드다, 상수만 들어간다 |
| `NB` | 보안 결함은 아니지만 고칠 가치가 있다 | 하드닝, 더 안전한 API로 바꿀 여지, 코드 품질 |

애매하면 `note` 칸에 이유를 쓰고 가장 가까운 레이블을 고른다. 판정할 수 없으면(코드가 부족함) `label`을 비워 둔다. 비운 항목은 가져오기(import)에서 빠지고 층별 대치 대상이 된다.

## 2. 맹검

판정 양식(`form.csv`)에는 **경고 위치(경로, 시작 줄)와 고정 약점 문구 하나**(`claimed_weakness`, 예: "path traversal / unsafe file access")만 있다. 도구 이름, 규칙 ID, 규칙 메시지, 심각도, 정책, 스냅샷 종류(base/head)는 숨겨져 있다(DESIGN §6.3-4). 도구가 낸 CWE 태그 목록과 경고 줄 범위도 숨긴다. 도구마다 같은 약점을 다른 CWE 목록과 길이로 표시해서 그것만으로 도구를 알 수 있기 때문이다(문구 표: `specs/cwe/triage-categories.yaml`). 판정자는 판정이 끝날 때까지 `key.jsonl`, 실행 결과 디렉터리, 도구 SARIF를 열지 않는다. 항목 순서는 시드로 섞여 있다.

주변 코드는 `context/<item>.txt`에 있다(시작 줄만 `>`로 표시, 위아래 8줄). 더 넓은 맥락이 필요하면 로컬 클론에서 해당 파일을 연다. 이때도 도구 결과는 보지 않는다.

## 3. 절차

```bash
# 1) 층화 표본과 맹검 양식 만들기 (층 = 도구 × 공통 심각도 × 언어, 층당 최대 n개)
cpb triage sample results/<replay run> --out work/triage/r1 --n-per-stratum 96 --seed 20261130
cpb triage sample results/<recall run> --out work/triage/e1 --n-per-stratum 96 --seed 20261130   # E1 V⁺ 잔존 경고
# 2) 판정자가 work/triage/r1/form.csv 의 label, note 칸을 채운다 (스프레드시트 가능, CSV로 저장)
# 3) 레이블 가져오기 (판정자 ID는 가명)
cpb triage import work/triage/r1/form.csv --key work/triage/r1/key.jsonl --rater R1 --out labels/g3-R1.jsonl
# 4) 두 번째 판정자가 같은 양식을 독립적으로 채운 뒤 일치도
cpb triage agree labels/g3-R1.jsonl labels/g3-R2.jsonl     # Cohen κ, PABAK, Gwet AC1, 유병률
# 5) 레이블로 마찰 지표 다시 계산
cpb score results/<replay run> --labels labels/g3-R1.jsonl
```

- `work/triage/`에는 제3자 코드 발췌가 들어 있으므로 **커밋하지 않는다**(`work/`는 gitignore). 커밋하는 것은 레이블 파일뿐이며, 레이블 파일에는 항목 ID, 경고 식별자(PR, 도구, 규칙, 경로, 줄), 레이블, 가명 판정자 ID만 있다.
- 층당 96건은 비율 0.5에서 95% CI 반폭 ±10%p 기준이다(DESIGN §6.3-2). 층의 경고가 그보다 적으면 전부 판정한다.

## 4. 확정치 조건

- 표본의 20% 이상을 두 사람이 독립 판정하기 전에는 모든 수치를 **"예비(preliminary, 1인 판정)"**로 표시한다. `cpb score --labels`가 레이블 파일에서 2인 판정 비율을 계산해 보고서에 적는다(두 판정자의 레이블을 한 파일에 합쳐 넘긴다).
- `cpb triage agree`는 한쪽만 판정한 항목 수(`only_a`, `only_b`)와 공통 비율(`coverage`)도 낸다.
- 목표 일치도: κ ≥ 0.7 또는 AC1 ≥ 0.7. 불일치는 조정 기록(누가, 왜)과 함께 해소한다. `load_labels`는 판정자가 여럿이면 판정자 ID 순서상 첫 레이블을 쓰므로, 조정 결과는 별도 판정자 ID(예: `ADJ`)로 가져와 그 파일만 채점에 쓴다.

## 5. 미공개 취약점으로 보이면

`TP-sec`이면서 공개 권고문이 없어 보이면 `note`에 `embargo`라고 쓰고 DESIGN §11.3 절차를 따른다. 해당 항목은 공개 결과에서 제외한다.

## 6. G1 검증(수정 커밋 검증)

G1 사람 검증(언어별 200건: 커밋이 CVE 수정인가, L이 취약 위치를 덮는가, CWE가 맞는가, L 정밀도)은 아직 도구가 없다. 양식은 `labels/g1-verification.jsonl`의 한 줄에 `{"cve_id": ..., "valid": true|false, "covers": true|false, "cwe_ok": true|false, "l_core_lines": n, "rater": "R1"}`를 쓰는 것으로 정했다. `valid: true`인 CVE만 검증 하위 집합(DESIGN §6.5)으로 채점된다. 판정은 도구 실행 결과를 보기 전에 해야 하므로 v0.2 표본에 대해서는 이미 조건이 깨졌다. 사전 등록 이후의 test 세트에서 처음부터 다시 한다.
