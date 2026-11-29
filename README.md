# ci-policy-bench

> **상태: v0.1 부분 구현.** 파이프라인과 오프라인 합성 샘플은 동작합니다. 실제 CVE 데이터와 실제 도구로는 아직 실행하지 않았고, 따라서 **연구 결과는 아직 없습니다**. 설계 전체는 [DESIGN.md](DESIGN.md), 구현 현황은 [DESIGN.md §9.4](DESIGN.md#94-v01-구현-현황-2026-11-29)를 참조하세요.

CI에 붙이는 보안 정적 분석 정책(어떤 규칙 세트를, 어떤 심각도부터, 어떤 범위로 PR 게이트에 걸 것인가)의 **탐지율, 오탐률, 개발자 마찰**을 공개 저장소와 CVE 수정 커밋으로 측정하는 재현 가능한 실증 연구 벤치마크입니다.

## 왜 필요한가

SAST 도구 평가는 대개 "도구 X가 취약점을 몇 % 찾는가"에서 멈춥니다. 실무에서 정하는 것은 **정책**입니다.

- CodeQL `default`와 `security-extended` 중 무엇을 켤까?
- Semgrep 경고 중 `HIGH`·`CRITICAL`만 막을까, 전부 막을까? CodeQL은 `security-severity` 7.0 이상만 막을까?
- 전체 스캔인가, 변경분(diff)만인가? 도구 두 개를 같이 돌릴 가치가 있는가?

ci-policy-bench는 이런 선택이 **실제 CVE 탐지**와 **근거 없는 PR 차단** 사이에서 만드는 트레이드오프(파레토 경계)를 같은 데이터, 같은 버전, 같은 지표로 보여 주는 것을 목표로 합니다.

## 연구 질문

| ID | 질문 |
|---|---|
| RQ1 탐지율 | 정책은 CVE 수정 커밋의 취약 버전에서 수정 위치에 경고를 내고, 그 경고는 수정 후 사라지는가? |
| RQ2 오탐률 | 합성 벤치마크(OWASP Benchmark)와 실제 코드에서 오탐은 얼마나 되는가? |
| RQ3 개발자 마찰 | 과거 PR 흐름에 정책을 걸었다면 얼마나 자주, 얼마나 근거 없이 막았을까? CI 시간은 얼마나 늘까? |
| RQ4 트레이드오프 | 정책 공간에서 탐지율과 마찰의 파레토 경계는 어떻게 생겼는가? |
| RQ5 일반화 | 합성 벤치마크 점수가 실제 CVE 탐지율을 예측하는가? |

## 핵심 지표 (요약)

- **Recall_fix**: 취약 버전에서 수정 위치·유형이 맞는 경고가 있고, 수정 후 코드의 대응 위치에서 같은 규칙이 더는 울리지 않는 CVE의 비율. 우연 수준(치환 기준선)과 "CVE 공개 전에 있던 규칙만" 기준(Recall_fix^pre)을 함께 보고
- **Residual Alert Rate**: 위치가 맞는 경고가 수정 후에도 모두 남아 있는 CVE의 비율(Recall_loc = Recall_fix + RAR)
- **Youden J = TPR − FPR**: OWASP Benchmark 범주 평균(합성 정답)
- **추정 정밀도 P̂ / 유효 오탐률 eFPR**: 층화 표본의 사람 판정으로 추정
- **PR Block Rate, False Blocks per 100 PRs, CI Overhead**: PR 재생 기반 마찰 지표. 사람 판정은 경고 단위로 한 번만 하고(맹검), 정책별 값은 그 레이블에서 계산
- **파레토 경계와 정책 효용 U_λ = Recall_fix − λ·FalseBlocks/100**

정확한 정의와 수식은 [DESIGN.md §7](DESIGN.md#7-평가-지표-정의)에 있습니다.

## 빠른 시작

필요한 것: [uv](https://docs.astral.sh/uv/)(0.12.19에서 확인), git(2.39에서 확인), Python 3.12~3.14(없으면 `uv sync`가 받아 옵니다. 이때만 네트워크가 필요합니다). macOS(arm64)에서 Python 3.12와 3.14로 확인했고, CI는 Ubuntu에서 3.12·3.13·3.14를 돌립니다.

```bash
git clone https://github.com/ch015/ci-policy-bench.git
cd ci-policy-bench
uv sync --frozen                               # uv.lock 그대로 설치
uv run pytest                                  # 로컬 fixture만 사용, 네트워크 없음
uv run cpb run examples/sample/experiment.yaml # 합성 샘플: select → tools → score → report
```

샘플 실행은 `results/sample-recall-<id>/`에 `scores.json`, `report.md`, `manifest.json` 등을 씁니다. 같은 입력이면 `scores.json`과 `report.md`는 바이트 단위로 같습니다. 출력 일부:

```
| policy | n | failed / partial | Recall_loc | Recall_fix | RAR | Pers | Recall_fix^pre | chance Recall_loc | ...
| `grep:all` | 7 | 0 / 0 | 85.7% [66.7%, 100.0%] | 71.4% [50.0%, 100.0%] | 14.3% [0.0%, 50.0%] | ... | 0.0% [0.0%, 0.0%] | 23.0% | ...
| `syn-pattern:all` | 7 | 0 / 0 | 100.0% [100.0%, 100.0%] | 71.4% [50.0%, 100.0%] | 28.6% [0.0%, 50.0%] | ... | 57.1% [50.0%, 66.7%] | 34.4% | ...
```

**샘플은 합성입니다.** 저장소, `SYN-` 식별자, 두 도구(`syn-pattern`, `syn-flow`)의 SARIF는 모두 이 프로젝트가 만든 가짜이고, 실제 도구나 프로젝트에 대해 아무것도 말하지 않습니다. grep 기준선(B2)만 샘플 코드에 실제로 실행됩니다. 샘플에는 잔존 경고, 파일 이름 변경, 순수 삽입 수정, 시간 홀드아웃, 미러, 비OSI 라이선스, SAST 비적용 CWE, 규칙 테스트 누수 같은 경계 사례를 일부러 넣었습니다. 샘플은 CVE 7건, 프로젝트 3개라 가설 판정은 판정 전 조건(분모 30, 군집 10 이상)에 걸려 모두 `inconclusive`입니다.

## v0.1에서 되는 것과 안 되는 것

| 된다 | 아직 안 된다 |
|---|---|
| diff hunk 줄 대응으로 잔존 판정, Recall_loc / Recall_fix / RAR / Pers (골든 테스트 G-1~G-8) | 실제 CVEfixes 데이터, 실제 Semgrep·CodeQL·Bandit로 실행한 결과 |
| 치환 기준선(우연 수준), 프로젝트 클러스터 부트스트랩 CI, Bonferroni, McNemar·Clopper-Pearson(보조) | 사전 등록, G1 사람 검증(언어별 200건), 따라서 v0.1 DoD |
| Recall_fix^pre(규칙 생성일, 미상이면 "측정 불가"와 하한·상한), 픽스처 누수 표시(Semgrep형 규칙 저장소) | CodeQL 쿼리의 생성일과 테스트 누수 검사 |
| H2, H4(탐지) 판정 출력(작은 표본·경계 구간은 `inconclusive`) | H4의 언어별 계산(지금은 전체), H1·H3(v0.2 이후) |
| SARIF 정규화: Semgrep(규칙 YAML 심각도), CodeQL, Bandit, gosec, 일반 | SARIF JSON 스키마 검증 |
| 필터·프로젝트 단위 분할, OSI 허용 라이선스 20종의 V⁻ 문구 확인, CVEfixes 허용 컬럼 ingest(합성 DB로 테스트) | 저장소 메타데이터(SPDX, 미러) 자동 수집. 지금은 손으로 쓴 파일을 씀 |
| 시간 홀드아웃 봉인 **메커니즘**(입력 데이터셋 안에서 공개일로 분리, 솔트 해시) | 봉인 대상 소스(MoreFixes·GHSA) 읽기. CVEfixes v1.0.8만 쓰면 봉인 대상은 0건 |
| Python 함수 경계(`ast`) | JS/TS 함수 경계(func 기준이 line 기준으로 대체됨), tree-sitter |
| Semgrep·CodeQL·Bandit 어댑터 코드, 실행 전 버전 정확 비교, Semgrep 규칙 checkout SHA 대조, CodeQL 쿼리 팩 버전 고정 | 그 어댑터의 실제 실행 검증(Semgrep은 가짜 스크립트로, 나머지는 명령 구성만 테스트), Opengrep·gosec 어댑터 |
| 체크섬 확인 후 데이터셋 내려받기, 저장소 클론, 도구 내용까지 해시한 run_id | 컨테이너·네트워크 차단 실행, 실행 캐시, 도구 비결정성 측정 |
| — | 오탐(RQ2), 마찰(RQ3), 정책 경계(RQ4), 합성-실제 일치(RQ5) |

## 실제 데이터로 실행하려면 (검증 전)

`experiments/v0.1-recall.yaml` 머리말에 순서가 있습니다. 요약하면 다음과 같습니다. 이 경로는 아직 끝까지 실행해 보지 않았습니다.

```bash
cpb fetch dataset --spec specs/datasets/cvefixes-1.0.8.yaml --dest data/cvefixes   # 12.7 GB, md5 확인
# 압축을 풀고
cpb ingest cvefixes --db <CVEfixes.db> --out data/cvefixes/dataset.jsonl          # 코드·작성자 정보 제거
# data/repos.yaml 작성(SPDX, 미러 여부, 로컬 디렉터리) — v0.1은 수동
cpb fetch repos --dataset data/cvefixes/dataset.jsonl --dest data/repos
cpb fetch dataset --spec specs/datasets/cwe-4.21.yaml --dest data/cwe
cpb run experiments/v0.1-recall.yaml          # 또는 --stage select / --stage tools, 이어서
cpb score results/<run_id>
cpb report results/<run_id>
```

Semgrep CE, Bandit(`bandit[sarif]`), CodeQL은 사용자가 직접 설치합니다. CodeQL은 GitHub CodeQL 약관에 동의한 뒤, 쿼리 팩이 함께 들어 있는 CodeQL 번들(v2.27.6)을 내려받는 것을 전제로 합니다(오프라인 동작은 미확인). 설정의 도구 버전, Semgrep 규칙 SHA, CodeQL 쿼리 팩 버전이 설치된 것과 다르면 도구를 실행하기 전에 멈춥니다. 시간 홀드아웃 솔트는 `.env_template`을 참고해 `CPB_HOLDOUT_SALT`로 넘깁니다(`.env`는 커밋하지 않습니다).

## 대상 (계획)

- **도구**: Semgrep CE / Opengrep 엔진, CodeQL CLI(표준 쿼리 스위트), Bandit, gosec, 단순 grep 기준선
- **Semgrep 계열 규칙**: Semgrep의 결과 공개 허가 여부에 따라 현행 `semgrep-rules` 또는 라이선스 변경 직전 스냅샷(2024-12-13, LGPL-2.1 + Commons Clause). `opengrep-rules`는 같은 시점에서 갈라진 뒤 archived된 사본입니다
- **언어**: v0.1 Python, JavaScript/TypeScript → v0.3 Java → v0.4 Go
- **정답 데이터**: CVEfixes, MoreFixes, SAP Project KB, GitHub Advisory Database, OWASP Benchmark(Java/Python)
- **출력 형식**: SARIF 2.1.0 (Errata 01)

## 원칙

- **공개 대상만**: OSI 승인 라이선스(SPDX `isOsiApproved`)이고 GitHub에서 유지되는(미러가 아닌) 공개 저장소와 공개 데이터셋만 분석합니다. 대상 프로젝트에 PR이나 이슈를 만들지 않습니다.
- **LLM 미사용**: 정답 구성, 판정, CWE 대응, 보고서 어디에도 LLM을 쓰지 않습니다.
- **사전 등록**: 가설과 판정 규칙을 test 세트 실행 전에 공개 등록합니다.
- **개인정보·제3자 코드 제거**: 데이터셋의 코드 본문과 커밋 작성자 정보는 수집 단계에서 버립니다.
- **재배포하지 않음**: 규칙, 쿼리, 도구 바이너리, 대상 코드, GPL 벤치마크는 저장소에 넣지 않고 고정 버전으로 내려받습니다. 공개 결과에서는 코드 조각을 제거합니다.
- **재현성**: 엔진 버전, 규칙 커밋 SHA, 데이터셋 DOI와 해시, 대상 커밋 SHA, 컨테이너 digest, 난수 시드를 모두 고정하고 실행 매니페스트로 추적합니다.
- **조정된 공개**: 분석 중 미공개 취약점으로 보이는 결과가 나오면 공개 결과에서 제외하고 해당 프로젝트에 비공개로 알립니다.

## 서드파티 라이선스 주의

이 저장소의 코드와 문서는 MIT입니다(제3자 자료 고지는 [NOTICE](NOTICE)). 단, 이 벤치마크가 사용하는 외부 구성 요소는 각자의 조건을 따릅니다. 예:

- Semgrep 규칙(`semgrep/semgrep-rules`, 2024-12-13 이후): Semgrep Rules License v1.0 (배포 금지, 내부 사업 목적 사용)
- Semgrep 규칙 2024-12-13 직전 스냅샷, Opengrep 규칙(`opengrep/opengrep-rules`, archived): LGPL-2.1 + Commons Clause v1.0
- CodeQL CLI: GitHub CodeQL Terms and Conditions (학술 연구, OSI 코드베이스 분석, GitHub.com에서 호스팅·유지되는 OSI 코드베이스에 한한 자동화 분석용 DB 생성 허용, 재배포 금지). **사용자가 약관에 동의하고 직접 내려받아야 합니다.** CodeQL 쿼리(`github/codeql`)는 MIT
- OWASP Benchmark: GPL-2.0(Java) / GPL-3.0(Python)
- CVEfixes: 코드 MIT, 데이터 CC BY 4.0. MoreFixes: MIT / Apache-2.0 / CC BY 4.0 혼합 고지. SAP Project KB: Apache-2.0 + CC0-1.0. GitHub Advisory Database: CC BY 4.0
- CWE: MITRE CWE Terms of Use (사본에 저작권 표시와 약관 재현)

자세한 내용과 확인 상태는 [DESIGN.md §4](DESIGN.md#4-데이터셋-도구-대상과-라이선스)와 [§14 사실 확인 로그](DESIGN.md#14-사실-확인-로그)를 참조하세요. 이 문서는 법률 자문이 아닙니다.

## 로드맵

| 버전 | 내용 |
|---|---|
| v0.0 | 규모 산정(필터 후 표본 수, 스냅샷당 비용), 예산 상한, Semgrep·GitHub 사용 문의, 시간 홀드아웃 봉인 |
| v0.1 (진행 중) | CVEfixes 기반 RQ1 파일럿(Python, JS/TS), Semgrep/CodeQL/Bandit/grep 기준선, 잔존 판정과 우연 수준, 규칙 선행 재현율, 사전 등록, 재현 파이프라인. 파이프라인과 합성 샘플 완료, 실데이터·사전 등록 미완 |
| v0.2 | 오탐: OWASP Benchmark(H1 Python), 수정 후 잔존 경고, 맹검 판정 표본, Opengrep 엔진 |
| v0.3 | 마찰: PR 재생, CI Overhead(정책별 실제 구성), 억제 주석 채굴, Java(H1 Java) |
| v0.4 | 정책 공간 전체와 파레토 분석, diff 스캔 마찰, Go, 판정자 간 일치도 |
| v0.5 | 층별 일반화, 미탐 원인 분석 |
| v0.6~0.9 | 외부 도구 어댑터, 보고서 도구, 지표 동결 |
| v1.0 | `ci-policy-bench-1.0` 사양 동결, 기준 결과와 기술 보고서 공개 |

## 기여

지표 정의, 정답 구성, 선행 연구 제보를 환영합니다. [CONTRIBUTING.md](CONTRIBUTING.md)를 참고하세요. 기여물은 공개 자료와 일반 지식에만 기반해야 하며, 소속 조직의 비공개 정책이나 코드를 포함하면 안 됩니다.

## 라이선스

[MIT](LICENSE) © 2026 CH015
