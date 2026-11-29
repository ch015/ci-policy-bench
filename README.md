# ci-policy-bench

> **상태: 설계 단계 (v0.1-rev1, 코드 없음).** 설계 전체는 [DESIGN.md](DESIGN.md)를, 독립 검토 반영 내역은 [REVIEW-RESPONSE.md](REVIEW-RESPONSE.md)를 참조하세요.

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

이 저장소의 코드와 문서는 MIT입니다. 단, 이 벤치마크가 사용하는 외부 구성 요소는 각자의 조건을 따릅니다. 예:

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
| v0.1 | CVEfixes 기반 RQ1 파일럿(Python, JS/TS), Semgrep/CodeQL/Bandit/grep 기준선, 잔존 판정과 우연 수준, 규칙 선행 재현율, 사전 등록, 재현 파이프라인 |
| v0.2 | 오탐: OWASP Benchmark(H1 Python), 수정 후 잔존 경고, 맹검 판정 표본, Opengrep 엔진 |
| v0.3 | 마찰: PR 재생, CI Overhead(정책별 실제 구성), 억제 주석 채굴, Java(H1 Java) |
| v0.4 | 정책 공간 전체와 파레토 분석, diff 스캔 마찰, Go, 판정자 간 일치도 |
| v0.5 | 층별 일반화, 미탐 원인 분석 |
| v0.6~0.9 | 외부 도구 어댑터, 보고서 도구, 지표 동결 |
| v1.0 | `ci-policy-bench-1.0` 사양 동결, 기준 결과와 기술 보고서 공개 |

## 사용법

아직 코드가 없습니다. v0.1에서 다음과 같은 형태를 목표로 합니다(계획).

```bash
# 한 번에: select → run → score → report 를 차례로 실행 (v0.1 DoD)
cpb run     experiments/v0.1-recall.yaml

# 단계별 실행(같은 결과)
cpb select  experiments/v0.1-recall.yaml   # CVE 정답 선택, 필터, 분할
cpb run     experiments/v0.1-recall.yaml --stage tools   # 컨테이너에서 도구 실행 → SARIF
cpb score   results/<run_id>               # 지표 계산 + 부트스트랩 CI
cpb report  results/<run_id>               # Markdown/HTML 보고서
```

## 기여

설계 단계의 피드백(지표 정의, 정답 구성, 선행 연구 제보)을 환영합니다. 기여 가이드(CONTRIBUTING.md)는 v0.1에서 추가합니다. 기여물은 공개 자료와 일반 지식에만 기반해야 하며, 소속 조직의 비공개 정책이나 코드를 포함하면 안 됩니다.

## 라이선스

[MIT](LICENSE) © 2026 CH015
