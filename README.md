# ci-policy-bench

> **상태: v0.3.** 두 가지를 합니다.
>
> 1. **`cpb advise`**: 내 저장소의 최근 PR을 재생해, 어떤 SAST CI 정책(도구, 규칙 범위, 심각도 임계, 차단 여부)을 켜면 PR을 얼마나 막는지 재고, 정책을 골라 CI 설정을 써 줍니다.
> 2. **벤치마크**: 같은 정책들이 실제 CVE 수정 커밋(E1)과 OWASP Benchmark(E2)에서 얼마나 탐지하는지 잽니다.
>
> 공개 저장소 4개(Python, JS, Go, Java)에서 advise를 끝까지 실행해 확인했습니다([docs/advise-validation.md](docs/advise-validation.md)). 벤치마크는 아직 사전 등록과 사람 판정 전이라 **가설을 판정하는 결과가 아닙니다.** 특히 E1(실제 CVE) 전체 299건 실행은 133건에서 중지해 **집계한 재현율이 없습니다**(아래 "E1"). 변경 내역은 [CHANGELOG.md](CHANGELOG.md), 설계는 [DESIGN.md](DESIGN.md)에 있습니다.

## 내 데이터로 5분 안에 써 보기

필요한 것은 다음과 같습니다.
- [uv](https://docs.astral.sh/uv/)(또는 pipx)와 git
- 분석할 저장소의 **로컬 clone**(전체 이력, `--depth` 없이)
- macOS나 Linux(arm64·x86_64)

```bash
# 1) 설치 (CLI만, 프로젝트 가상환경 없이)
uv tool install git+https://github.com/ch015/ci-policy-bench
#    또는: pipx install git+https://github.com/ch015/ci-policy-bench

# 2) 스캐너 설치: 고정 버전, 체크섬 검증, ~/.cache/ci-policy-bench 아래 (약 30초)
cpb setup                          # 2024-12 semgrep-rules 스냅샷 + Opengrep 2.1.0 + Bandit 1.9.4
cpb setup --with semgrep,gosec     # (선택) Semgrep CE 1.187.0, gosec 2.30.0 + Go 1.27.4
cpb tools                          # 무엇이 설치되었는지

# 3) 내 저장소의 최근 PR 20개를 재생해 정책 추천
cpb advise --repo ~/src/my-service --prs 20 --out advise-out

# 4) 결과
open advise-out/advise.html        # 또는 advise.md, advise.json, configs/github-actions.yml
```

`cpb advise`는 다음 순서로 동작합니다.

1. 저장소 언어(Python, JavaScript/TypeScript, Java, Go)를 감지하고 최근 PR을 고릅니다. PR은 머지 커밋이고, squash 머지 저장소면 first-parent 커밋입니다.
2. 각 PR의 base와 head를 설치된 스캐너로 스캔합니다.
3. 후보 정책마다 다음을 표로 냅니다. 모두 **이 저장소에서 잰 값**입니다.
   - PR 차단 비율과 95% 구간
   - PR당 신규 경고
   - head에 이미 있는 경고
   - 전체 스캔 시간과 PR당 스캔 시간
   - 억제 주석 수
4. 같은 표에 이 프로젝트 벤치마크의 탐지력을 나란히 보여 줍니다. 실제 CVE에서의 Recall_loc(E1)과 OWASP Benchmark 점수(E2)이고, **내 저장소에서 잰 값은 아닙니다.** v0.3.0이 싣는 요약에는 E2(Python·Java)만 있고 E1은 없습니다.
5. 한도 안에서 탐지력이 가장 높은 **차단 정책**을 고릅니다. 한도를 넘지만 더 많이 잡는 정책이 있으면 **보고 전용 정책**으로 함께 고릅니다.
6. 바로 쓸 수 있는 GitHub Actions 워크플로를 씁니다.
   - Semgrep·Opengrep은 `--baseline-commit`을 써서 PR이 새로 만든 경고에서만 실패합니다.
   - Bandit은 base의 같은 파일을 기준선으로 씁니다.
   - CodeQL은 `security-extended` 워크플로와 차단 설정 방법을 씁니다.

실제 출력 일부(pallets/flask `49943b5a`, 최근 머지 PR 20개, 2026-12-02 스캔, 2026-12-03 최종 코드로 `--rescore`):

```
Limits: block at most 10% of PRs; preference: detection.
**Block PRs with `semgrep+codeql-ext`.** On the last 20 PRs it would have blocked 0% (0/20; 95% CI 0%–17%); benchmark detection for your languages: no E1 data; E2 OWASP Benchmark score python 13.5.
No E1 recall (real CVE fixes) is available for these languages or policies, so candidates within the limits are ranked by the E2 OWASP Benchmark score (synthetic test cases), then block rate, then scan time.

Measured on this repository: blocked PRs, new alerts, alerts already at head, scan time. From the ci-policy-bench benchmark (not this repository): E1 recall on real CVE fixes, E2 OWASP Benchmark score.

| policy | would block | new alerts/PR mean (p95) | alerts at head | full scan s | PR scan s (median) | E1 Recall_loc (benchmark) | E2 score | fits limits? |
|---|---|---|---|---|---|---|---|---|
| `semgrep+codeql-ext` | 0% (0/20; 95% CI 0%–17%) | 0.00 (0) | 37 | 57.3 | 68.1 | no benchmark data | python 13.5 | yes |
…
| `codeql:security-extended:high` | 0% (0/20; 95% CI 0%–17%) | 0.00 (0) | 8 | 15.0 | 34.2 | no benchmark data | python 11.4 | yes |
| `opengrep:all` | 0% (0/20; 95% CI 0%–17%) | 0.00 (0) | 28 | 2.9 | 3.0 | no benchmark data | python 10.0 | yes |
| `bandit:all` | 10% (2/20; 95% CI 1%–32%) | 0.60 (1) | 1081 | 1.7 | 0.9 | no benchmark data | python 9.3 | yes |
| `opengrep+bandit` | 10% (2/20; 95% CI 1%–32%) | 0.60 (1) | 1109 | 4.6 | 4.1 | no benchmark data | python 8.4 | yes |
| `semgrep+bandit` | 10% (2/20; 95% CI 1%–32%) | 0.60 (1) | 1110 | 44.0 | 34.3 | no benchmark data | python 8.4 | yes |
```

### 우선순위와 한도

| 옵션 | 뜻 |
|---|---|
| `--max-block-rate 0.05` | 막아도 되는 PR 비율의 상한(기본 0.10) |
| `--bound upper` | 점추정 대신 95% 상한으로 비교(PR 수가 적을 때 보수적) |
| `--max-ci-seconds 300` | 전체 스캔 시간 상한 |
| `--prefer friction` / `speed` | 한도 안에서 탐지력 대신 차단 비율, 스캔 시간 순으로 고름(기본 `detection`) |
| `--prs 50`, `--since 2026-06-01` | 재생할 PR 수나 기간 |
| `--tools opengrep,bandit,codeql` | 쓸 스캐너(기본: CodeQL을 뺀 설치된 전부) |
| `--rescore advise-out` | 다시 스캔하지 않고 한도만 바꿔 다시 고름 |
| `--scope full` | 모든 스캐너가 전체 트리를 스캔(아래 "측정 방법" 확인용) |

### 출력과 종료 코드

`advise.html`(스크립트·외부 자원 없는 단일 파일), `advise.md`, `advise.json`(기계용 전체 데이터), `new-alerts.sarif`(재생에서 나온 신규 경고), `configs/`(`github-actions.yml`, CodeQL이 들어가면 `codeql.yml`, 주의 사항 `README.md`).

| 종료 코드 | 뜻 |
|---|---|
| 0 | 추천함 |
| 2 | 입력 오류(경로 없음, git 저장소 아님, 얕은 clone, 없는 브랜치, 지원 언어 없음, 스캐너 없음 등. 무엇을 하면 되는지 함께 출력) |
| 3 | 한도를 만족하는 정책 없음(보고서는 씀) |
| 4 | 일부 PR에서 스캐너가 실패해 결과가 부분적임 |
| 1 | 예기치 않은 오류 |

모든 명령에 `--help`가 있습니다(`cpb advise --help`).

### 측정 방법과 한계

- **신규 경고**: 같은 도구·같은 규칙의 base 경고가 diff 줄 대응으로 옮겨 온 자리에 없는 head 경고입니다. PR은 신규 경고가 하나라도 있으면 "차단"입니다.
- **스캔 범위**
  - Semgrep CE·Opengrep·Bandit의 규칙은 파일 하나만 봅니다. 그래서 PR이 바꾼 파일만 스캔해도 신규 경고는 전체 스캔과 같습니다. flask PR 20개에서 `--scope full`과 비교해 신규 경고 12건이 정확히 같았습니다.
  - CodeQL과 gosec은 전체 트리를 스캔합니다.
- **처리량**(이 기기 실측: macOS arm64 12코어, 다른 작업과 공유): flask 100 PR(Opengrep + Bandit, 대상 언어 파일을 바꾼 PR 54개·파일 215개)은 재생 128.5초(분당 46.7 PR), 전체 144초였습니다. CodeQL을 넣으면 PR마다 base·head DB를 만들어 훨씬 느립니다. flask 20 PR(Semgrep + Opengrep + Bandit + CodeQL)은 1,107초, gson 20 PR(CodeQL Java)은 611초, chi 20 PR(gosec + CodeQL Go)은 308초였습니다.
- **PR 수가 적으면 구간이 넓습니다.** PR 20개에서 0건 차단이면 95% 상한이 17%입니다.
- **차단이 정당했는지(오탐인지)는 판정하지 않습니다.** 사람 판정 도구는 [docs/triage-guide.md](docs/triage-guide.md)에 있습니다.
- **벤치마크 탐지력**은 고정 버전 도구로 PyPI·npm CVE(E1)와 OWASP Benchmark(E2)에서 잰 값입니다. **v0.3.0에는 E1 값이 없습니다**(E1 실행 중지). 그래서 Python·Java 저장소는 E2 점수(합성 테스트 케이스)로, JavaScript·Go 저장소는 벤치마크 값 없이 차단 비율과 스캔 시간으로 순위를 정합니다. 설치된 스캐너 버전이 다르면 보고서가 표시합니다.
- **읽기 전용**: 대상 저장소는 git 명령으로 읽기만 합니다. 스캐너는 네트워크 기능을 끄고 돕니다(Semgrep metrics·버전 확인 끔, Go 모듈 내려받기 끔, CodeQL `--no-download`). 다만 호스트에서 실행되므로 네트워크 격리는 없습니다.
- **CodeQL**은 GitHub CodeQL Terms and Conditions를 따릅니다. 그래서 `cpb setup --with codeql --accept-codeql-terms`로 약관 동의를 명시해야 설치됩니다. 약관은 OSI 라이선스 코드베이스 분석과 학술 연구 등을 허용하며, **비공개 상용 코드에는 GitHub Code Security 라이선스가 필요할 수 있습니다.** 판단은 사용자 몫입니다.

### 문제 해결

| 증상 | 조치 |
|---|---|
| `shallow clone` | `git fetch --unshallow`(또는 `--depth` 없이 clone) |
| `no scanner available` | `cpb setup` |
| Go 저장소에서 gosec·CodeQL이 의존성 오류 | 대상 clone에서 `go mod download`를 한 번 실행(cpb는 모듈을 내려받지 않음) |
| Java에서 CodeQL 실패 | `cpb setup --with jdk`(CodeQL Java 추출에 JDK가 필요) |
| 오래 걸림 | `--prs`를 줄이거나 `--tools opengrep,bandit`. CodeQL은 PR마다 DB 두 개를 만든다 |

## 실사용 검증 (공개 저장소, 커밋 고정)

`cpb advise`를 공개 오픈소스 저장소 4개에 끝까지 실행했습니다. 대상 프로젝트에 PR이나 이슈는 만들지 않았습니다. 명령, 버전, 근거 표, 출력 일부는 [docs/advise-validation.md](docs/advise-validation.md)에 있습니다.

| 저장소 | 언어 | 커밋 | 재생한 PR | 차단 정책 | 보고 전용 | 소요 |
|---|---|---|---|---|---|---|
| [pallets/flask](https://github.com/pallets/flask) (BSD-3-Clause) | python | `49943b5a9441` | 20 merge (14 changed code) | `semgrep+codeql-ext` | — | 1107 s |
| [expressjs/express](https://github.com/expressjs/express) (MIT) | javascript | `43fca52d28a4` | 20 first-parent (7 changed code) | `opengrep:all` | — | 621 s |
| [go-chi/chi](https://github.com/go-chi/chi) (MIT) | go | `c64ed7d6635f` | 20 first-parent (18 changed code) | `opengrep:all` | — | 308 s |
| [google/gson](https://github.com/google/gson) (Apache-2.0) | java | `ed271aa1fd99` | 20 first-parent (18 changed code) | `codeql:security-extended` | — | 611 s |

- 스캔은 2026-12-02에 v0.3 작업 코드로 했고, 2026-12-03에 최종 코드와 패키지의 벤치마크 요약으로 `--rescore`(스캔 없이 다시 고름)했습니다.
- 네 저장소 모두 Semgrep·Opengrep·CodeQL·gosec 정책은 최근 20 PR을 하나도 막지 않았습니다(95% 상한 17%). flask의 Bandit 전체 규칙만 2/20을 막았고, 원인은 모두 `B101`(assert)입니다.
- 벤치마크 요약에 E1이 없어서 Python·Java는 E2 점수(합성)로, JavaScript·Go는 차단 비율과 스캔 시간으로 골랐습니다. express·chi의 `opengrep:all`은 "탐지력이 높다"가 아니라 "안 막고 가장 빠르다"는 뜻입니다.
- 첫 실행에서 chi는 CodeQL Go(`build-mode none` 미지원), gson은 JDK 부재로 종료 코드 4가 나왔습니다. autobuild와 `cpb setup --with jdk`로 고친 뒤 다시 실행해 실패 0으로 끝났습니다.
- 재채점 중 합집합 정책이 추천되면 `configs/` 작성이 실패하는 버그를 찾아 고쳤습니다.
- 실제 계정, GitHub Actions 등 원격 환경에서는 검증하지 않았습니다. 생성된 워크플로의 명령은 이 기기에서 로컬로만 실행해 확인했습니다.

## 벤치마크 결과 (v0.3, 2026-12-02)

**읽는 법**: 실제 데이터와 실제 도구로 얻은 수치입니다. 다만 사전 등록 전이고 정답(G1)과 경고(G3)의 사람 검증이 없습니다. Semgrep·Opengrep 수치는 모두 **2024-12-13 규칙 스냅샷**(`0f5a85ce`, LGPL-2.1 + Commons Clause)에 대한 것으로, 현행 규칙과 다릅니다.

**도구**(모두 호스트 실행, `CPB_NO_CONTAINER=1`)
- Semgrep CE 1.187.0, Opengrep 2.1.0: 스냅샷마다 3번 실행하고 과반 경고를 씁니다.
- Bandit 1.9.4
- CodeQL CLI 2.27.6: `python-queries` 1.9.2, `javascript-queries` 2.5.2, `java-queries` 1.12.2(JDK 21)
- grep 기준선(B2)

### E1: 실제 CVE 수정 커밋 (RQ1)

**E1 전체 299건 실행은 133건에서 중지했습니다. 집계한 재현율이 없으며, 이 절의 어떤 수치도 전체 표본 추정이 아닙니다.**

- **선택**: GHSA 수정 커밋 중 메타데이터상 적격인 839건(PyPI·npm, 2022–2025 공개, 프로젝트당 여러 건 허용)을 clone 단계 필터(DESIGN §4.4)에 통과시켜 **299건(CVE)**을 골랐습니다. 탈락 사유와 건수는 다음과 같습니다.
  - 라이선스 OSI 아님 189, 저장소 너무 큼 161, 미러·미유지 79
  - 단일 부모 아님 50, 수정 커밋 없음 18, 대상 언어 소스 변경 없음 15, 부모 시점 라이선스 미확인 14
  - 다언어 10, 뒤엉킨 수정 9, API로 저장소 조회 불가 5
- **실행**: `experiments/v0.3-recall.yaml`을 2026-12-02 22:09(KST)부터 호스트에서 병렬 3으로 돌렸습니다. CVE 133건(CVE ID 순으로 CVE-2009-2959 … CVE-2024-27306, 프로젝트 107개, Python 55·JavaScript 55·TypeScript 23)이 끝난 시점(경과 29,396초, 약 8시간 10분)에 소유자 결정으로 중지했습니다. 평균 처리량은 시간당 약 16건이었습니다(진행 줄의 CVE별 소요 중앙값 167초. 오래 걸린 건은 몇 시간이었습니다).
- **부분 결과를 집계하지 않은 이유**: `cpb run`은 모든 대상이 끝난 뒤에 `cves.json`·`alerts.jsonl`·`scores.json`을 한 번에 씁니다. 중지한 실행에는 채점할 결과 파일이 없습니다. `limit`을 쓰면 해시로 무작위 부분 표본을 고르므로 끝난 133건과 같은 집합이 되지 않습니다. 끝난 133건은 주로 CVE ID가 앞선(오래된) 건들이라 대표 표본도 아닙니다. 그래서 억지로 집계하지 않았습니다.
- **이어서 실행하기**: 같은 명령(`CPB_NO_CONTAINER=1 uv run cpb run experiments/v0.3-recall.yaml`)을 다시 실행하면 됩니다. 끝난 133건의 도구 실행 SARIF는 실행 캐시(`work/v0.3-cache`, 이 기기에서 2.9 GB)에서 읽습니다. 스냅샷 체크아웃과 위치 색인은 다시 합니다. 다만 다음을 알아 두어야 합니다.
  - 캐시는 실행한 기기의 작업 디렉터리에만 있고 저장소에 들어가지 않습니다. 새 clone에서는 299건을 처음부터 실행합니다(이 기기의 평균 처리량으로 약 18시간 추정).
  - 캐시 키는 도구 실행 코드(`tools/*.py`, `snapshot.py`)의 해시와 도구 설정입니다. 이 파일들이 바뀌면 캐시가 무효가 됩니다.
- **그래서 `cpb advise`가 싣는 벤치마크 요약(`resources/benchmark-summary.json`)에는 E1이 없습니다.** advise 보고서의 E1 열은 "no benchmark data"로 나오고, 정책 순위는 E2 점수(Python·Java), 그다음 차단 비율로 정합니다.
- 이전 실측(v0.2, 14건)은 [docs/results-v0.2.md](docs/results-v0.2.md)에 있습니다.

### E2: OWASP Benchmark (합성 정답, RQ2)

Score = 100 × 범주 평균 J(J = TPR − FPR). 점추정입니다.

OWASP Benchmark for Python `f1291485`(테스트 1,230개, 실제 취약 452개)와 OWASP Benchmark for Java `cf1a3e95`(테스트 2,740개, 실제 취약 1,415개)입니다. 2026-12-03에 깨끗한 작업 트리(커밋 `f05d647`)에서 실행했습니다(`results/v0.3-owasp-python-f06040b2707e`, `results/v0.3-owasp-java-c4500da3a241`, 각 167초·374초). `cpb advise`가 싣는 벤치마크 요약은 이 두 실행에서 만들었습니다. 괄호 안은 범주 평균 TPR / FPR입니다.

| 정책 | BenchmarkPython Score (TPR / FPR) | BenchmarkJava Score (TPR / FPR) |
|---|---|---|
| `codeql:security-extended` | 13.2 (0.32 / 0.19) | 62.0 (1.00 / 0.38) |
| `codeql:default` | 13.2 (0.32 / 0.19) | 55.8 (0.79 / 0.23) |
| `codeql:security-extended:high` | 11.4 (0.27 / 0.15) | 52.9 (0.91 / 0.38) |
| `opengrep+codeql-ext` | 13.5 (0.53 / 0.40) | 44.5 (1.00 / 0.55) |
| `semgrep+codeql-ext` | 13.5 (0.53 / 0.40) | 41.1 (1.00 / 0.59) |
| `opengrep:all` | 10.0 (0.36 / 0.26) | 40.7 (0.81 / 0.40) |
| `semgrep:all` | 10.0 (0.36 / 0.26) | 34.9 (0.79 / 0.44) |
| `opengrep:high` | 12.0 (0.29 / 0.17) | 3.6 (0.17 / 0.14) |
| `semgrep:high` | 12.0 (0.29 / 0.17) | 1.6 (0.17 / 0.15) |
| `bandit:all` | 9.3 (0.25 / 0.16) | — |
| `opengrep+bandit` | 8.4 (0.41 / 0.33) | — |
| `semgrep+bandit` | 8.4 (0.41 / 0.33) | — |
| `grep:all` | 1.5 (0.11 / 0.10) | — |
| `bandit:high` | -3.3 (0.04 / 0.07) | — |

- Python에서는 모든 정책의 Score가 14 미만입니다. Java에서는 CodeQL `security-extended`가 가장 높습니다(62.0).
- Semgrep CE와 Opengrep은 같은 규칙 스냅샷에서 Python 점수가 같았습니다. Java에서는 Opengrep이 더 높았습니다(40.7 대 34.9).
- `:high`(심각도 ERROR만)는 Java에서 TPR이 0.17로 크게 떨어집니다.
- Bandit `high`는 Python Score가 음수입니다(-3.3). 잡은 비율보다 오탐 비율이 높습니다.
- 합성 테스트 케이스이므로 실제 코드의 탐지력과 같다고 볼 근거는 없습니다(RQ5는 E1 결과가 있어야 봅니다).

CodeQL이 BenchmarkPython의 SQL 인젝션을 하나도 못 찾은 원인은 [docs/codeql-sqli-owasp-python.md](docs/codeql-sqli-owasp-python.md)에 있습니다. 테스트 케이스가 DB 연결을 프로젝트 도우미 함수로 얻는데, CodeQL의 싱크 모델이 이 함수를 따라가지 못합니다.

### 도구 비결정성: 3회 실행 규칙

v0.2에서 Semgrep CE가 같은 스냅샷에서 실행마다 경고 몇 개를 다르게 냈습니다(DESIGN §10.4). 그래서 v0.3부터 Semgrep CE와 Opengrep은 스냅샷마다 3번 실행하고, 3번 중 2번 이상 나온 경고만 씁니다(`repeat: 3`). 실행별 점추정과 불안정 경고 수도 기록합니다.

- **E2 최종 실행**(2026-12-03): Python·Java 모두 Semgrep·Opengrep의 불안정 경고가 0건이었습니다.
- **E2 Java 이전 실행**(2026-12-02, 커밋 `e22b9bb` + 미커밋 변경): Semgrep Java에서 불안정 경고 2건이 나왔고, 과반 규칙으로 빠졌습니다. 최종 실행과 정책 Score는 같았습니다.
- **E1**: 실행을 중지해 반복 실행 요약(`alerts_reps.jsonl`, 실행별 점추정)이 없습니다.

### 벤치마크 재현

데이터 단계(GHSA, 규칙 스냅샷, OWASP, CWE)와 v0.2 명령은 [docs/results-v0.2.md](docs/results-v0.2.md)에 있습니다. v0.3은 그 위에서 다음을 실행합니다.

```bash
git clone https://github.com/ch015/ci-policy-bench.git && cd ci-policy-bench
uv sync --frozen
# 고정 스캐너(호스트). CodeQL은 약관에 동의하는 경우에만
uv run cpb fetch tool --spec specs/tools/opengrep-2.1.0.yaml --dest data/tools
uv run cpb fetch tool --spec specs/tools/bandit-1.9.4.yaml   --dest data/tools
uv run cpb fetch tool --spec specs/tools/semgrep-1.187.0.yaml --dest data/tools   # 그다음 data/tools/semgrep-1.187.0/bin을 PATH에
uv run cpb fetch tool --spec specs/tools/temurin-jdk-21.0.13.1.yaml --dest data/tools  # E2 Java용 JAVA_HOME
uv run cpb fetch codeql --spec specs/tools/codeql-bundle-2.27.6.yaml --platform osx64 --dest data/codeql-host --accept-codeql-terms
# E1 전체 적격 표본: 메타데이터만으로 적격인 839건 전부, 프로젝트당 여러 건(GHSA 내려받기는 docs/results-v0.2.md)
uv run cpb ingest ghsa --root data/ghsa --years 2022,2023,2024,2025 --out data/v03/ghsa.jsonl
uv run cpb sample --dataset data/v03/ghsa.jsonl --out data/v03/sample.jsonl --per-group 100000 --max-per-project 0 --seed 20261130
GITHUB_TOKEN=... uv run cpb meta repos --dataset data/v03/sample.jsonl --out data/v03/repos.yaml
uv run cpb fetch repos --dataset data/v03/sample.jsonl --meta data/v03/repos.yaml --max-repo-kb 300000 --full --dest data/repos
CPB_NO_CONTAINER=1 uv run cpb run experiments/v0.3-recall.yaml        # 299건. v0.3에서는 133건에서 중지함. 다시 실행하면 끝난 도구 실행은 캐시(work/v0.3-cache)에서 읽음
uv run cpb fetch git --spec specs/sources/owasp-benchmark-java.yaml --dest data/owasp/BenchmarkJava
CPB_NO_CONTAINER=1 uv run cpb run experiments/v0.3-owasp-python.yaml
CPB_NO_CONTAINER=1 uv run cpb run experiments/v0.3-owasp-java.yaml
# advise가 싣는 요약. v0.3.0은 E2만으로 만들었음(E1이 끝나면 --e1 results/<v0.3-recall run>을 더함)
uv run cpb bench-summary --e2 python=results/<python run> --e2 java=results/<java run> --out src/ci_policy_bench/resources/benchmark-summary.json
# 판정 양식(E1 V⁺ 잔존 경고 풀, 끝난 E1 실행이 필요)
uv run cpb triage sample results/<v0.3-recall run> --out work/triage/e1
```

오프라인 합성 샘플(네트워크 없음)은 다음과 같습니다. `uv run pytest`, `uv run cpb run examples/sample/experiment.yaml`. 샘플의 저장소, `SYN-` 식별자, 두 도구의 SARIF는 이 프로젝트가 만든 가짜이고, 실제 도구나 프로젝트에 대해 아무것도 말하지 않습니다. 같은 입력이면 `scores.json`과 `report.md`가 바이트 단위로 같습니다.

## 되는 것과 안 되는 것 (v0.3)

"된다"는 실제 데이터·실제 도구·실제 공개 저장소로 끝까지 실행해 결과를 확인한 것만 적었습니다. 합성 fixture로만 확인한 기능은 그렇게 표시했습니다.

**된다(실제로 끝까지 실행해 확인함)**
- `cpb advise`: 공개 저장소 4개(Python flask, JavaScript express, Go chi, Java gson)에서 최근 PR 20개를 재생해 표, 추천, `configs/`를 냈습니다. flask는 100 PR도 실행했습니다. 대상 커밋, 명령, 출력은 [docs/advise-validation.md](docs/advise-validation.md)에 있습니다.
- `cpb setup`·`cpb tools`: Opengrep, Bandit, Semgrep CE, gosec + Go, Temurin JDK를 고정 체크섬으로 이 기기(macOS arm64)에 설치했습니다.
- E2: OWASP Benchmark Python·Java를 Semgrep CE, Opengrep, Bandit(Python), CodeQL로 실행했습니다(위 표).
- Opengrep, Bandit, gosec 실제 실행: E2와 advise 검증에서 했습니다. gosec은 advise(chi)에서만 실행했습니다.

**부분적으로 된다**
- E1 전체 적격 표본: 299건 선택까지 했고, 실행은 133건에서 중지했습니다. 집계한 재현율이 없습니다(위 "E1").
- 생성된 GitHub Actions·CodeQL 워크플로: YAML 파싱과 명령의 로컬 실행만 확인했고, GitHub Actions 위에서는 실행하지 않았습니다.
- E1 V⁺ 잔존 경고 판정 풀(`cpb triage sample <recall 실행>`): 합성 fixture로만 확인했습니다. 끝난 E1 실행이 없어 실제 풀은 만들지 못했습니다.

**안 된다(이유)**
- **E1 재현율과 advise의 E1 열**: E1 실행을 중지했고, 부분 실행은 도구가 집계하지 않습니다. advise의 E1 열은 "no benchmark data"입니다.
- **가설 판정**: 사전 등록 전이고, 정답(G1)과 경고(G3)의 사람 판정이 없습니다. 도구는 사람 판정을 대신하지 않습니다(양식만 제공).
- **오탐·FBR**: 차단이 정당했는지는 사람 판정이 필요합니다.
- **Java·Go의 E1**: E1은 PyPI·npm CVE만 다룹니다. Go는 E2도 없습니다.
- **E3(여러 저장소 PR 재생) 대규모 재실행**: v0.2 파일럿(4개 저장소)에서 늘리지 않았습니다.
- **컨테이너 이미지**: 제공하지 않습니다. v0.3은 호스트 실행(`CPB_NO_CONTAINER=1`)으로 측정했습니다.
- **CodeQL 자동 설치**: `cpb setup --with codeql`은 사용자가 `--accept-codeql-terms`로 약관 동의를 밝혀야 합니다. 이 프로젝트의 검증은 이미 받아 둔 번들로 했습니다.
- **Windows, 비공개 저장소, 원격 CI·실제 계정**: 검증하지 않았습니다.

**LLM**: 정답 구성, 판정, 매칭, 추천, 보고서 어디에도 LLM을 쓰지 않습니다. 실제 모델 결과는 없습니다.

## 왜 필요한가

SAST 도구 평가는 대개 "도구 X가 취약점을 몇 % 찾는가"에서 멈춥니다. 실무에서 정하는 것은 **정책**입니다.

- CodeQL `default`와 `security-extended` 중 무엇을 켤까?
- Semgrep 경고 중 `HIGH`만 막을까, 전부 막을까?
- 도구 두 개를 같이 돌릴 가치가 있는가?

ci-policy-bench는 이런 선택이 만드는 트레이드오프를 보여 줍니다. 한쪽은 **실제 CVE 탐지**, 다른 쪽은 **PR 차단(마찰)**입니다. 벤치마크는 공개 데이터에서 같은 데이터, 같은 버전, 같은 지표로 재고, `cpb advise`는 사용자 저장소에서 잽니다.

| ID | 연구 질문 |
|---|---|
| RQ1 탐지율 | 정책은 CVE 수정 커밋의 취약 버전에서 수정 위치에 경고를 내고, 그 경고는 수정 후 사라지는가? |
| RQ2 오탐률 | 합성 벤치마크와 실제 코드에서 오탐은 얼마나 되는가? |
| RQ3 개발자 마찰 | 과거 PR 흐름에 정책을 걸었다면 얼마나 자주, 얼마나 근거 없이 막았을까? |
| RQ4 트레이드오프 | 탐지율과 마찰의 파레토 경계는 어떻게 생겼는가? |
| RQ5 일반화 | 합성 벤치마크 점수가 실제 CVE 탐지율을 예측하는가? |

핵심 지표는 다음과 같고, 정의는 [DESIGN.md §7](DESIGN.md#7-평가-지표-정의)에 있습니다.
- **Recall_loc**: 취약 버전에서 수정 위치·CWE 계열이 맞는 경고가 있는 CVE 비율
- **Recall_fix**: 그 경고가 수정 후 사라진 CVE 비율
- **RAR**: 위치가 맞는 경고가 수정 후에도 남은 CVE 비율. Recall_loc = Recall_fix + RAR
- **우연 수준(B1)**
- **OWASP Youden J**
- **PR Block Rate**
- **FBR·FB/100**: 사람 판정이 필요

## 원칙

- **공개 대상만**: 벤치마크는 OSI 승인 라이선스의 유지되는 공개 저장소와 공개 데이터셋만 분석합니다. 대상 프로젝트에 PR이나 이슈를 만들지 않습니다.
- **LLM 미사용**.
- **사전 등록**: 가설과 판정 규칙을 test 세트 실행 전에 공개 등록합니다(아직 미완).
- **개인정보·제3자 코드 제거**: 데이터셋의 코드 본문과 작성자 정보는 수집 단계에서 버리고, 공개 결과에서 코드 조각을 뺍니다.
- **재배포하지 않음**: 규칙, 쿼리, 도구 바이너리, 대상 코드, GPL 벤치마크는 저장소에 넣지 않습니다. 고정 버전·체크섬으로 사용자가 내려받습니다.
- **재현성**: 엔진 버전, 규칙 커밋, 데이터셋 해시, 대상 커밋, 시드를 고정하고 실행 매니페스트로 추적합니다.
- **조정된 공개**: 미공개 취약점으로 보이는 결과는 공개 결과에서 제외하고 해당 프로젝트에 비공개로 알립니다.

## 서드파티 라이선스 주의

이 저장소의 코드와 문서는 MIT입니다(제3자 자료 고지는 [NOTICE](NOTICE)). 이 도구가 내려받거나 실행하는 구성 요소는 각자의 조건을 따릅니다.

- Semgrep 규칙 2024-12-13 직전 스냅샷: LGPL-2.1 + Commons Clause v1.0. 현행 `semgrep/semgrep-rules`는 Semgrep Rules License v1.0입니다.
- Semgrep CE·Opengrep 엔진: LGPL-2.1. Bandit·gosec: Apache-2.0. Go: BSD-3-Clause. Temurin JDK: GPL-2.0 + Classpath Exception.
- CodeQL CLI: GitHub CodeQL Terms and Conditions(재배포 금지, 사용자가 동의하고 직접 내려받음). CodeQL 쿼리는 MIT.
- OWASP Benchmark: GPL-2.0(Java) / GPL-3.0(Python). GitHub Advisory Database: CC BY 4.0. CWE: MITRE CWE Terms of Use.

자세한 내용은 [DESIGN.md §4](DESIGN.md#4-데이터셋-도구-대상과-라이선스)에 있습니다. 이 문서는 법률 자문이 아닙니다.

## 로드맵

| 버전 | 내용 |
|---|---|
| v0.1 | 파이프라인, 합성 샘플, Recall_fix·RAR·우연 수준 |
| v0.2 | 실제 데이터·실제 도구 첫 실행(E1 14건, E2 Python, E3 파일럿), 맹검 판정 도구 |
| v0.3 (현재) | `cpb advise`·`cpb setup`, E1 전체 적격 표본 선택(299건, 실행은 133건에서 중지), E2 Java, Opengrep·Bandit·gosec 실제 실행, 3회 실행 규칙, 공개 저장소 실사용 검증 |
| v0.4 | 사전 등록과 사람 판정(G1, G3), diff 스캔 마찰, 정책 공간 전체와 파레토 분석 |
| v0.5~0.9 | 층별 일반화, 미탐 원인 분석, 외부 도구 어댑터, 지표 동결 |
| v1.0 | 사양 동결, 기준 결과와 기술 보고서 |

## 기여와 보안

지표 정의, 정답 구성, 선행 연구 제보를 환영합니다. [CONTRIBUTING.md](CONTRIBUTING.md)를 참고하세요. 기여물은 공개 자료와 일반 지식에만 기반해야 하며, 소속 조직의 비공개 정책이나 코드를 포함하면 안 됩니다. 보안 문제는 [SECURITY.md](SECURITY.md)에 적힌 대로 GitHub 비공개 취약점 보고로 알려 주세요.

## 라이선스

[MIT](LICENSE) © 2026 CH015
