# ci-policy-bench 설계 문서 (DESIGN.md)

- 상태: **v0.2**. 실제 공개 CVE 수정 커밋(GHSA)과 고정 버전 Semgrep CE·CodeQL CLI로 E1·E2·E3을 표본 규모로 처음 실행했다(§9.5). 사전 등록, 사람 판정(G1 검증, G3 경고 판정)은 아직 하지 않았다. v0.1 범위의 상태는 §9.4. 설계는 rev2(독립 검토 반영 + 사실 확인 보강 §14.5·§14.6 + 비용 추정 §10.5)에 v0.2 변경(§9.5, §14.7)을 더했다.
- 작성일: 2026-11-29 (개정: 2026-11-29 rev1, 같은 날 rev2, 2026-11-30 v0.2 구현 반영)
- 라이선스: MIT (본 저장소의 코드와 문서. 외부 도구, 규칙, 데이터셋, 분석 대상 저장소는 각자의 라이선스와 약관을 따른다. §4 참조)

## 목차

0. 한 줄 요약 · 1. 배경과 동기 · 2. 연구 질문과 가설 · 3. 범위와 비범위 · 4. 데이터셋, 도구, 대상과 라이선스 · 5. 관련 표준, 도구, 선행 연구 · 6. 정답(평가) 데이터 구성 · 7. 평가 지표 정의 · 8. 실험 설계와 기준선 · 9. 아키텍처와 디렉터리 구조 · 10. 언어, 의존성과 재현성 · 11. 윤리와 안전 · 12. 위험, 한계와 타당성 위협 · 13. 로드맵 · 14. 사실 확인 로그 · 15. 열린 질문

> **사실 확인 표기 규칙**
> - ✅ **확인**: 1차 출처(저장소 LICENSE 파일, GitHub API 메타데이터, 공식 문서, 표준 원문 사이트)를 작성일 기준으로 직접 확인함. 방법과 날짜는 §14 "사실 확인 로그"에 기록.
> - 🔎 **2차 확인**: 웹 검색 결과 요약이나 2차 문헌으로만 확인함. 인용 전에 원문을 확인해야 함.
> - ⚠️ **미확인**: 일반 지식이나 추정에 기반함. 구현 전에 확인해야 함.
> - ⚖️ **법적 해석 필요**: 사실(약관 원문)은 확인했지만 이 프로젝트의 사용 방식에 적용되는지는 법적 해석에 달려 있음. 이 문서는 법률 자문이 아님.

---

## 0. 한 줄 요약

CI에 붙이는 보안 정적 분석 규칙(Semgrep/Opengrep 규칙, CodeQL 쿼리 팩, 언어별 린터)이 **실제 CVE를 얼마나 잡는지(탐지율)**, **얼마나 틀리게 울리는지(오탐률)**, **개발자 흐름을 얼마나 막는지(마찰)**를 공개 저장소와 CVE 수정 커밋으로 측정한다. 나아가 "어떤 규칙 묶음을 어떤 심각도 기준으로 PR을 막을 것인가"라는 **CI 정책 설정**이 탐지와 마찰 사이에서 어떤 트레이드오프를 만드는지 정량화하는 재현 가능한 실증 연구 벤치마크다.

## 1. 배경과 동기

- SAST 도구의 탐지 성능에 관한 실증 연구는 이미 여럿 있다(§5). 그러나 대부분 **도구 단위**(예: "도구 X가 CVE의 몇 %를 찾는가")를 평가한다. 실무에서 실제로 결정하는 것은 **정책 단위**다. 어떤 규칙 세트를 켤지, 어떤 심각도부터 PR을 막을지, 전체 스캔을 할지 변경분(diff)만 볼지를 정한다. 정책 단위의 탐지-마찰 트레이드오프를 공개 데이터로 재현할 수 있게 측정한 자료는 드물다. ⚠️ 미확인: 체계적 문헌 조사 전이다(v0.1 과제).
- 개발자가 정적 분석 도구를 꺼리는 주요 이유로 오탐과 경고 표시 방식이 꼽혀 왔다(Johnson et al., ICSE 2013 ✅ 게재처). Google의 경험 보고는 "개발자가 아무 조치도 하지 않은 경고"를 **유효 오탐(effective false positive)**으로 정의했다(Sadowski et al., Tricorder, ICSE 2015 ✅ 원문). 같은 논문은 코드 리뷰 시점 분석에 "very low effective false positive rate (< 10%)"를 강제하고, 분석기의 "not-useful rate"가 10% 이상이면 보호 관찰, 25%를 넘으면 즉시 끌 수 있다고 적는다 ✅. 각주는 이 10% 기준이 Coverity 등 다른 분석 플랫폼과 같다고 밝힌다 ✅. 다만 이것은 한 회사의 내부 운영 기준이고, 개발자 피드백(Not useful 클릭)으로 잰 값이다. 이 프로젝트의 eFPR은 판정자 판단으로 잰 값이라 정의가 다르다. 그래서 10% 기준은 **비교 참고선**으로만 결과 그림에 표시하고, 가설 판정 규칙이나 λ의 근거로는 쓰지 않는다. 이 프로젝트는 이 "마찰" 개념을 공개 데이터로 측정할 수 있는 대리 지표(proxy)로 바꾸려 한다.
- 합성 벤치마크(OWASP Benchmark, NIST Juliet)의 점수와 실제 CVE 탐지율 사이에는 큰 차이가 보고되었다. 예: Java SAST 도구는 합성 벤치마크에서 잘 작동하지만 실제 취약점은 12.7%만 탐지했다는 보고가 있다(Li et al., ESEC/FSE 2023 ✅ 초록). 이 프로젝트는 두 종류의 평가를 **같은 규칙, 같은 설정**으로 함께 보고해 이 차이를 정책 수준에서 드러낸다.

## 2. 연구 질문과 가설

### 2.1 연구 질문 (Research Questions)

| ID | 질문 | 핵심 지표(§7) |
|---|---|---|
| **RQ1 탐지율** | 정책 π(규칙 세트 + 임계값 + 스캔 범위)는 실제 CVE 수정 커밋의 취약 버전에서, 수정된 위치에 해당 취약점 경고를 내는가? 그 경고가 수정 후 사라지는가? | Recall_loc, Recall_fix (fix-sensitive recall), 우연 수준 대비 초과 재현율, 규칙 선행(pre-CVE) 재현율, CWE별 재현율 |
| **RQ2 오탐률** | 정책 π는 정답이 있는 합성 벤치마크와 실제 저장소의 수정 후 버전에서 얼마나 많은 오탐을 내는가? | TPR/FPR/Youden J(합성), Alert Density, 표본 기반 추정 정밀도 P̂, Residual Alert Rate |
| **RQ3 개발자 마찰** | 정책 π를 PR 게이트로 걸었다면 과거 PR(커밋) 흐름을 얼마나 자주, 얼마나 정당하지 않게 막았을까? CI 시간은 얼마나 늘어나는가? | PR Block Rate, False Block Rate, Alerts per PR, CI Overhead, Suppression Density |
| **RQ4 정책 트레이드오프** | 정책 공간(규칙 세트 × 심각도 임계값 × diff/full)에서 탐지율과 마찰의 파레토 최적 경계는 어떻게 생겼는가? 도구 조합(합집합)은 경계를 얼마나 옮기는가? | Pareto frontier, 정책 효용 U_λ(π), 조합 이득 ΔRecall_union |
| **RQ5 일반화**(v0.5+) | 결과가 언어, CWE, 프로젝트 규모, Scorecard 점수 구간에 따라 얼마나 달라지는가? 합성 벤치마크 점수가 실제 CVE 탐지율을 예측하는가? | 층별 지표, 순위 상관(Spearman ρ, Kendall τ) |

### 2.2 가설과 판정 규칙 (사전 등록)

**사전 등록 절차**: 아래 가설, 판정 규칙, 주요 비교 목록(§7.6), 표본 크기(§6.1, §6.3)를 **OSF Registries**에 등록한다(결정, 2026-11-29). 공개 시각 기록이 남고 연구 분야를 가리지 않는 공개 등록 서비스이기 때문이다. 서비스의 현행 이용 조건은 등록 시점에 다시 확인한다. 등록은 **test 세트에 처음 도구를 실행하기 전**에 한다(v0.1 DoD의 선행 조건). 등록일과 등록 URL을 이 절에 적는다. 등록 이후 바뀐 내용은 "등록 후 변경"으로 표시하고 탐색적 분석으로 따로 보고한다.

**판정 결과는 세 가지다**: 지지(supported) / 기각(rejected) / 결론 없음(inconclusive). 모든 CI는 프로젝트 단위 클러스터 부트스트랩 95% CI(§7.6)다. 기본 매칭 기준은 (func, family)(§6.4)이고, 사람이 검증한 하위 집합(§6.5)에서도 같은 판정을 반복한다. 두 결과가 다르면 둘 다 보고한다.

| ID | 가설 | 지지 | 기각 | 검정 가능 시점 |
|---|---|---|---|---|
| **H1 합성-실제 괴리** | OWASP Benchmark 점수는 실제 CVE 탐지율을 잘 예측하지 못한다 | 단위 셀(아래) 기준 Spearman ρ의 95% CI 상한 < 0.5 | CI 하한 ≥ 0.5 | Python: v0.2, Java: v0.3. **JS/TS와 Go에는 OWASP Benchmark가 없어 검정하지 않는다** ✅(OWASP는 Java와 Python만 제공) |
| **H2 잔존 격차** | 위치가 맞는 탐지 가운데 상당 부분은 수정 후에도 같은 규칙이 대응 위치에서 계속 울린다 | Persistence Ratio(§7.1)의 95% CI 하한 > 0.10 | CI 상한 < 0.10 | v0.1 |
| **H3 임계값 무릎** | 차단 임계값을 all → ≥high로 올리면 마찰은 크게 줄고 탐지는 조금 준다 | 도구별로 FB/100 상대 감소율의 CI 하한 ≥ 50% **이고** Recall_fix 감소(절대값, %p)의 CI 상한 ≤ 10%p | FB/100 감소율 CI 상한 < 50% **또는** Recall_fix 감소 CI 하한 > 10%p | v0.4 |
| **H4 조합 이득** | 서로 다른 엔진(패턴 기반 Semgrep, 데이터 흐름 기반 CodeQL)의 합집합은 단일 도구보다 탐지가 의미 있게 높다 | ΔRecall_union(§7.4)의 CI 하한 > 0.05 | CI 상한 < 0.05 | v0.1(탐지만), v0.4(마찰 동반) |
| **H5 diff 스캔** | diff 범위 스캔은 PR당 경고를 크게 줄이면서 도입 시점 탐지를 거의 유지한다 | **보류**: 취약점 도입 커밋(VCC) 정답 소스를 정할 때까지 판정 규칙을 등록하지 않는다(§6.6, §12) | — | VCC 소스 확정 후(v0.4 이후) |

- **판정 전 조건(등록 전 변경, 2026-11-29, 구현 검토 M-09)**: 퍼센타일 클러스터 부트스트랩은 비율이 0이나 1에 있거나 클러스터가 적으면 폭이 0인 구간을 낸다. 이런 구간을 그대로 "기각"으로 바꾸지 않도록, 다음 중 하나라도 해당하면 판정을 **결론 없음**으로 둔다. (a) 해당 지표의 분모가 30 미만(H2는 Recall_loc에 잡힌 CVE 수, H4는 두 정책이 모두 정상 실행된 CVE 수). (b) 프로젝트 군집이 10개 미만. (c) 정의된 부트스트랩 복제가 95% 미만. (d) 구간 폭이 0. 군집을 무시한 Clopper-Pearson 정확 구간을 함께 보고해 경계 사례를 점검한다(판정에는 쓰지 않는다). 사전 등록 전이므로 이 조건은 등록 문서에 포함한다.
- **H4의 비교 집합**: 두 정책과 그 합집합을 **세 정책이 모두 정상 실행된 CVE**에서만 비교한다. 실패가 한쪽에만 있으면 ΔRecall_union이 한쪽으로 치우치기 때문이다(구현 검토 m-06). 제외한 CVE 수를 보고한다.
- **H1의 분석 단위**: 정책 수십 개는 같은 실행을 사후 필터로 만든 중첩 집합이라 서로 독립이 아니다. 그래서 H1은 정책이 아니라 **(도구·스위트, CWE 범주) 셀**을 단위로 쓴다. 도구·스위트는 중첩되지 않는 단위로 사전에 고정한다(`semgrep-rules`, `codeql:security-extended`, `bandit`, `grep-baseline`. `codeql:default`는 security-extended의 부분 집합이라 제외). CWE 범주는 OWASP Benchmark 범주와 G1의 CWE가 둘 다 있는 것만 쓴다. 셀마다 x = OWASP 범주 Youden J, y = 해당 CWE의 Recall_fix다. ρ의 CI는 CVE와 테스트 케이스를 동시에 재표본해 구한다. 셀 수가 12개 미만이면 결론 없음으로 처리한다.
- **H2의 의미**: Recall_fix ≤ Recall_loc은 정의상 항상 성립한다. 그래서 H2는 "차이가 있다"가 아니라 **"잔존 비율이 10%를 넘는다"**는 크기 가설로 둔다. 10%라는 경계는 "탐지로 집계한 경고 10건 중 1건 이상이 수정과 무관한 경고"를 실무적으로 의미 있는 수준으로 본 사전 선택이다. 근거가 약하다는 점을 인정하고, 경계값 5%와 20%의 결과도 함께 보고한다.
- **H3과 H4의 경계값**(50%, 10%p, 5%p)도 같은 성격의 사전 선택이다. 결과 표에는 경계값과 무관하게 효과 크기와 CI를 그대로 싣는다.
- 선행 연구의 "여러 SAST를 합치면 탐지율이 오른다"는 보고(Charoenwet et al., ISSTA 2024: 단일 SAST 52%는 초록 ✅, 조합 78%는 서론 ✅)를 H4가 정책 수준에서 재검증한다.

## 3. 범위와 비범위

### 3.1 범위 (In scope)

- **분석 방식**: 정적 분석(SAST)만. 대상 코드를 실행하지 않는다.
- **도구와 규칙(단계적 확대)**
  - v0.1: Semgrep CE(엔진) + `semgrep/semgrep-rules`(고정 커밋), CodeQL CLI + 표준 쿼리 팩(`default`, `security-extended` 스위트), Bandit(Python 기준선).
  - v0.2+: Opengrep 엔진(규칙은 §4.5-2의 대안 경로에 따름), gosec(Go), 언어 추가.
- **언어**: v0.1은 **Python, JavaScript/TypeScript**(빌드 없이 분석할 수 있는 언어로 시작해 CodeQL 추출 실패를 변수에서 뺀다). v0.3에 Java, v0.4에 Go를 추가한다.
- **정답 데이터**: 공개 CVE 수정 커밋 데이터셋(CVEfixes, MoreFixes, SAP Project KB, GitHub Advisory Database의 커밋 참조)과 합성 벤치마크(OWASP Benchmark Java/Python).
- **CI 시뮬레이션**: 공개 저장소의 과거 커밋/PR을 로컬에서 재생(replay)해 "이 정책이 그때 PR 게이트였다면"을 계산한다. 실제 GitHub Actions를 대상 저장소에서 돌리지 않는다.
- **정책 공간**: 규칙 세트 선택, 심각도 임계값, 신뢰도(confidence) 필터, diff/full 범위, 도구 조합.

### 3.2 비범위 (Out of scope)

- DAST, IAST, 퍼징, SCA(의존성 취약점 스캔), 시크릿 스캔, IaC 스캔. 단 SCA와 시크릿 스캔은 v1.0 이후 후보다.
- 상용 SAST 제품 평가(라이선스와 결과 공개 제약 때문에). GitHub Advanced Security 유료 기능도 제외한다.
- 새 규칙 작성이나 기존 규칙 개선 제안. 이 프로젝트는 측정만 한다. 원인 분석 결과로 규칙 개선 아이디어가 나올 수는 있다.
- 새 취약점(0-day) 발굴과 공개. 우연히 발견하면 §11.3 절차를 따른다.
- 대상 저장소에 PR, 이슈, 코멘트를 보내는 개입 실험. 실제 개발자 대상 사용자 연구(설문, 인터뷰)도 v1.0 이후 별도 윤리 심의를 거쳐 검토한다.
- 비공개 저장소, 회사 코드, 라이선스가 OSI 승인 라이선스가 아닌 저장소.
- LLM 기반 취약점 탐지 도구 평가(v1.0 이후 확장 후보. 같은 하네스에 "탐지기"로 꽂을 수 있게 인터페이스만 열어 둔다. 그때를 위한 시간 홀드아웃은 지금 봉인한다. §6.1-6).
- **LLM 사용 전반**: v0.x~v1.0 파이프라인은 LLM을 쓰지 않는다. 판정 보조, CWE 대응, 수정 위치 추출, 필터링, 보고서 작성 어디에도 쓰지 않는다. 따라서 LLM 호출 비용은 0이고, LLM 출력이 정답이나 판정에 섞여 생기는 순환성도 없다. 이 원칙을 바꾸려면 설계 개정과 사전 등록 변경이 필요하다.

### 3.3 클린룸 원칙

- 공개 표준(CWE, SARIF, NIST SSDF), 공개 도구, 공개 데이터셋, 공개 저장소, 일반 지식만 사용한다.
- 특정 조직의 내부 CI 정책, 내부 규칙, 비공개 스캔 결과, 비공개 문서는 참조하지 않는다. 기여 가이드(CONTRIBUTING, v0.1)에 같은 원칙을 명시하고 기여자에게 확인을 받는다.
- 정책 프리셋(§8.2)은 공개 문서에 나온 도구 기본값과 공개 스위트 이름에서만 만든다.

## 4. 데이터셋, 도구, 대상과 라이선스

### 4.1 CVE 수정 커밋 데이터셋

| 데이터셋 | 저장소 | 라이선스 | 확인 | 내용 | 사용 계획 |
|---|---|---|---|---|---|
| CVEfixes | `secureIT-project/CVEfixes` | 코드 MIT, **데이터 CC BY 4.0** | ✅ (LICENSE.txt, README 배지, Zenodo 레코드 license `cc-by-4.0`) | NVD CVE ↔ 수정 커밋, 파일/메서드 단위 변경. **v1.0.8: 2024-07-23까지 공개된 CVE 11,873건, 프로젝트 4,249개, 수정 커밋 12,107개, CWE 272종** ✅(README). 버전 DOI **10.5281/zenodo.13118970**(Zenodo 게시 2024-07-28, `CVEfixes_v1.0.8.zip` 12,708,711,268 B) ✅. 개념 DOI 10.5281/zenodo.4476563(항상 최신으로 연결되므로 고정에 쓰지 않음) ✅. GitHub 릴리스 2024-07-30 ✅ | **v0.1 1차 소스**. 함수 단위 레이블 잡음 선행 보고가 있음(§6.5) |
| MoreFixes | `JafarAkhondali/Morefixes` | 수정분 MIT(CVEfixes 기반)/Apache-2.0(Prospector 기반), GHSA 데이터 CC BY 4.0, NVD는 공공 서비스. Zenodo 레코드 license `cc-by-4.0` | ✅ (LICENSE.txt, Zenodo API) | CVEfixes 확장. 버전 DOI **10.5281/zenodo.20776007**(2026-06-20, `dump-2026-06-20.sql.gz` 3,472,298,400 B, `patch-files2026-06-20.zip` 3,000,621,180 B), 개념 DOI 10.5281/zenodo.11199119 ✅. 논문 DOI 10.1145/3663533.3664036, PROMISE 2024 ✅ | v0.2 규모 확대. **시간 홀드아웃 봉인 소스**(§6.1-6) |
| SAP Project KB | `SAP/project-kb` | Apache-2.0(`vulnerability-data/**` 등) + **CC0-1.0**(`**/**.yaml` 등). REUSE.toml에 두 지정이 `precedence = "aggregate"`로 함께 있다 | ✅ (REUSE.toml) | 오픈소스 취약점 ↔ 수정 커밋(주로 Java) ⚠️ 수동 검증 범위 미확인. `vulnerability-data/` 아래 YAML 파일은 두 경로 패턴에 모두 걸린다. 둘 다 허용적 라이선스라 사용에는 지장이 없으나, 데이터 카드에는 두 라이선스를 모두 적는다 ⚖️ | v0.3 Java 고품질 하위 집합 |
| GitHub Advisory Database | `github/advisory-database` | CC BY 4.0 | ✅ (고정 커밋 `322bd466`의 `LICENSE.md`가 CC BY 4.0 원문, 2026-11-30) | OSV 형식 권고문. `references`에 수정 커밋 URL이 있는 경우가 있음. 수정 커밋도 `WEB` 유형으로 적힌다 ✅(2023년 권고 3,376건의 참조 유형은 `WEB`·`ADVISORY`·`PACKAGE`뿐) | CWE, 심각도, 패키지 교차 확인. **v0.2 실제 실행의 1차 소스**(CVEfixes 대체, §9.5) |
| OSV 스키마/서비스 | `ossf/osv-schema`, `google/osv.dev` | Apache-2.0(코드/스키마) | ✅ | 권고문 형식과 조회 API. **데이터 라이선스는 출처별로 다르다** ✅(`google/osv.dev` `docs/data.md`): GitHub·PyPA·Go·PSF 등은 CC BY 4.0, RustSec·GSD 등은 CC0 1.0, Ubuntu는 **CC BY-SA 4.0**. 이 프로젝트는 GHSA·PyPA(CC BY 4.0)만 쓰고, 동일조건(SA) 출처는 쓰지 않는다 | 메타데이터 정규화 |
| Big-Vul (MSR 2020) | `ZeoVan/MSR_20_Code_vulnerability_CSV_Dataset` | MIT(저장소) | ✅ (저장소), 데이터 조건 ⚠️ | C/C++. 함수 레이블 정확도 보고: Chen et al.(DiverseVul, RAID 2023) 수치 재인용 25.0%(PrimeVul Table I) ✅, Croft et al.(ICSE 2023) 표본 정확도 0.543(n=70) ✅ | **사용 안 함. 사유는 C/C++ 비범위 하나뿐이다**(잡음은 CVEfixes에도 비슷하게 보고되었으므로 제외 사유로 쓰지 않는다) |
| ReposVul | `Eshe0922/ReposVul` | **라이선스 미표시**(GitHub API `null`) | ✅ (라이선스 없음 확인) | 저장소 단위 데이터셋(ICSE 2024 Challenge Track 🔎) | **복사 금지**, 링크만 |
| CrossVul | Zenodo 10.5281/zenodo.4734050("Cross-Language Vulnerability Dataset with File Changes and Commit Messages", 2021-05-03) | CC BY 4.0(레코드 라이선스) | ✅ | 다언어. 함수 레이블 정확도 47.8%(Chen et al. 수치, PrimeVul Table I 재인용) ✅. 파일 본문을 담으므로 CVEfixes와 같은 제3자 코드 문제가 있다 | v0.x 사용 안 함(CVEfixes·MoreFixes로 충분하고 레이블 정확도가 더 낮음). v0.5 이후 교차 확인용 후보 |

### 4.2 합성(정답 레이블) 벤치마크

| 벤치마크 | 저장소 | 라이선스 | 확인 | 비고 |
|---|---|---|---|---|
| OWASP Benchmark (Java) | `OWASP-Benchmark/BenchmarkJava` | **GPL-2.0** | ✅ | 최신 GitHub 릴리스 태그 `1.2beta`(2016-10-01) ✅. 저장소는 계속 갱신됨(2026-11 푸시) ✅. **v1.2 테스트 케이스 2,740개** ✅(공식 페이지). 정답 CSV(`expectedresults-*.csv`) 형식은 ⚠️ 체크아웃 후 확인 |
| OWASP Benchmark (Python) | `OWASP-Benchmark/BenchmarkPython` | **GPL-3.0** | ✅ | 릴리스 태그 없음 ✅. 커밋 SHA로 고정. 공식 페이지는 **v0.1을 "preliminary release"로, 테스트 케이스 1,230개**로 적는다 ✅. 고정 후보 SHA `f1291485808b66e20ddb6b01b10dc71b3df8c8ba`(main, 2026-11-29)의 `expectedresults-0.1.csv`: 1,230행(실제 취약 452, 비취약 778), 범주 14개 ✅. Java `expectedresults-1.2.csv`(SHA `10dfcc54ad02dcfcb358b0ba4a0fef8c919a6d17`): 2,740행(취약 1,415, 비취약 1,325), 범주 11개 ✅. 형식은 둘 다 `# test name, category, real vulnerability, cwe, Benchmark version: …` 머리줄 + `BenchmarkTest00001,pathtraver,true,22` ✅ |
| OWASP BenchmarkUtils | `OWASP-Benchmark/BenchmarkUtils` | GPL-3.0 | ✅ | 공식 스코어카드 생성기. 매칭 규칙(`BenchmarkScore.compare`, SHA `a52d37ee`) ✅: 테스트 케이스별로 **경고 CWE == 정답 CWE**이면 일치. 예외는 정답 564일 때 89 허용, CodeQL·AppScan·Veracode는 정답 328일 때 327 허용. 우리 채점기는 이 규칙을 그대로 옮기고(코드는 복사하지 않음, GPL), 결과를 교차 검증한다 |
| NIST SARD Juliet | samate.nist.gov | C/C++ 1.3: 미국 내 저작권 보호 대상 아님(퍼블릭 도메인) 🔎, C# 1.3: CC0 1.0 🔎, SARD test suite #111: "not subject to copyright protection and is in the public domain" + CC0 1.0 ✅(28,881 케이스, 112 CWE. 어느 언어판인지는 페이지 기준 ⚠️ 재확인), **#109 "Juliet Java 1.3 with extra support": 라이선스 문구 없음** ✅(없음 확인) | ✅/⚠️ | v0.3 Java 보조 세트 후보. Java판의 라이선스를 원문으로 확인하기 전에는 사용하지 않음 |

OWASP Benchmark 점수 정의: 점수는 Youden 지수((sensitivity + specificity) − 1 = TPR − FPR)를 0~100으로 정규화한 값이다 ✅(공식 scoring 탭). 보고 표의 합계 행이 "Average TPR | Average FPR | Average Score"이므로 범주 평균으로 합산한다 ✅. 다만 평균 공식이 명시되어 있지는 않다(동일 가중 평균은 표 구조에서 추론) 🔎. 우리 지표 정의는 §7.2.

### 4.3 분석 도구와 규칙

| 항목 | 저장소 | 라이선스/약관 | 확인 | 작성일 기준 최신 | 비고 |
|---|---|---|---|---|---|
| Semgrep CE (엔진) | `semgrep/semgrep` | LGPL-2.1 | ✅ | `v1.187.0`(2026-11-24) ✅ | 원격 지표 전송은 끈다. `--metrics off` 지원 ✅("If 'off', metrics are disabled altogether"). diff 모드는 `--baseline-commit` ✅ |
| Semgrep 규칙(현행) | `semgrep/semgrep-rules` | **Semgrep Rules License v1.0**(2024-12-13 갱신) | ✅ (LICENSE + 약관 페이지) | 기본 브랜치 `develop` HEAD `a5ad1714f00c…`(커밋일 2026-11-10, 2026-11-29 조회) ✅ | "자신의 내부 사업 목적으로만 사용", "규칙을 배포하거나 서비스로 제공 불가", 수정 시 수정 표시 의무 ✅. 실행 **결과**에 대한 제한 조항은 없음 ✅. 공개 연구 결과 발표가 허용 범위인지는 ⚖️ |
| Semgrep 규칙(라이선스 변경 전 스냅샷) | `semgrep/semgrep-rules` @ `0f5a85ceab1b82b193d0eaa418784c932d237d68` | **LGPL-2.1 + Commons Clause v1.0**(Licensor: Semgrep, Inc.) | ✅ | 커밋일 2024-12-13T09:04Z. 바로 다음 LICENSE 변경 커밋 `2a662d5bc1`(2024-12-13T16:38Z)부터 Semgrep Rules License v1.0 ✅. 그 전 LICENSE 변경은 2024-05-20(`80137c2932`) ✅ | **대안 경로의 규칙 소스**(§4.5-2). 2024-12 시점에 동결된 규칙이다 |
| Opengrep (엔진) | `opengrep/opengrep` | LGPL-2.1 | ✅ | `v2.1.0`(2026-11-25) ✅ | Semgrep CE 포크 |
| Opengrep 규칙 | `opengrep/opengrep-rules` | **LGPL-2.1 + Commons Clause v1.0**(Licensor: Semgrep, Inc.) | ✅ (LICENSE 원문) | **archived(읽기 전용)** ✅, 마지막 푸시 2025-11-28 ✅. 2025년 이전 마지막 커밋이 위 스냅샷과 같은 `0f5a85ceab`이므로 **semgrep-rules 라이선스 변경 직전 커밋에서 갈라진 포크**다 ✅(커밋 이력 대조). 이후 커밋은 README/LICENSE 정리뿐이다(2025-01) ✅. README: "These rules are intended for research, testing & benchmarking." ✅ | 규칙 내용이 위 스냅샷과 사실상 같으므로 **별도 규칙 세트로 쓰지 않는다**. Opengrep 엔진은 위 스냅샷 규칙으로 실행한다. "판매(Sell)" 금지 조건. 비영리 연구에는 문제없어 보이나 ⚖️ |
| CodeQL CLI | `github/codeql-cli-binaries` | **GitHub CodeQL Terms and Conditions**(독점) | ✅ (LICENSE.md 원문) | `v2.27.6`(2026-11-24) ✅ | 허용 조항 원문과 이 프로젝트에의 적용은 §4.5-3(⚖️). 재배포·호스팅 서비스 제공 금지 ✅. **컨테이너 이미지에 CLI를 포함해 배포하지 않는다**(§10.3). `--build-mode`는 `none`/`autobuild`/`manual`, `none`은 C#, Java, JS/TS, Python, Ruby 지원 ✅ |
| CodeQL 쿼리/라이브러리 | `github/codeql` | MIT | ✅ | 태그 `v1.27.0` ✅(쿼리 팩 버전 체계와의 관계 ⚠️) | 쿼리 팩 버전은 `codeql pack` 메타데이터로 고정 |
| CodeQL Action | `github/codeql-action` | MIT | ✅ | `v4.39.5` ✅ | 실제 CI 설정 예시 참고용. 실험은 로컬 CLI로 한다 |
| Bandit | `PyCQA/bandit` | Apache-2.0 | ✅ | `1.9.4`(2026-02-25) ✅ | Python 기준선 |
| gosec | `securego/gosec` | Apache-2.0 | ✅ | `v2.30.0`(2026-10-23) ✅ | Go 기준선(v0.4) |
| OpenSSF Scorecard | `ossf/scorecard` | Apache-2.0 | ✅ | `v5.7.0`(2026-11-19) ✅ | 대상 저장소 층화와 SAST 도입 여부 식별. **SAST 검사는 GitHub 호스팅 저장소만 지원** ✅ |
| SARIF | OASIS SARIF TC | OASIS IPR 정책(RF on RAND) | ✅ | **SARIF 2.1.0 + Errata 01**(OASIS Approved Errata, 2023-08-28) ✅ | 모든 도구 출력을 SARIF로 받는다 |
| sarif-om (Python) | `microsoft/sarif-python-om` | MIT | ✅ | 마지막 푸시 2024-04 ✅ | 객체 모델 후보. 오래되어 직접 파서를 쓸 수도 있음 |
| CWE | MITRE | CWE Terms of Use: 연구·개발·상업 목적 무료 사용, 사본에 MITRE 저작권 표시와 라이선스를 재현할 것 ✅ | ✅ | **CWE 5.0**(Schema 8.0, 하위 호환 깨짐) 2026-10-28 ✅, 같은 날 Schema 7.x용 **4.21** 병행 발표 ✅. 4.20(2026-04-30) 🔎, 4.19(2025-12-11) ✅, 4.18(2025-09-09) ✅ | 도구 경고 ↔ CVE의 CWE 일치 판정(§6.4). **고정 버전: 4.21**(§10.2) |

### 4.4 분석 대상 저장소

- CVE 데이터셋이 가리키는 GitHub 공개 저장소 중 다음을 **모두** 만족하는 것만 쓴다. CodeQL 약관이 "Open Source Codebase"를 OSI 승인 라이선스로 공개된 코드베이스로 정의하고, 자동화 분석 중 DB 생성을 "GitHub.com에 호스팅되고 유지되는" 코드베이스로 한정하기 때문이다 ✅(약관 원문, §4.5-3).
  1. **OSI 승인 라이선스**: GitHub API `license.spdx_id`를 **SPDX License List의 `isOsiApproved: true` 허용 목록**(목록 버전을 `specs/spdx/`에 고정)과 대조한다. spdx_id가 있어도 OSI 비승인인 라이선스(예: `CC-BY-4.0`, `CC0-1.0`, `WTFPL`은 `isOsiApproved: false` ✅)는 제외한다. `NOASSERTION`/`null`도 제외한다.
  2. **V⁻ 시점 라이선스**: HEAD의 라이선스와 별도로 V⁻ 커밋 시점 저장소 루트의 LICENSE 파일을 확인한다(같은 허용 목록, 라이선스 텍스트 식별 도구는 ⚠️ 선정 필요). 시점마다 라이선스가 다르면 V⁻ 시점 기준으로 판정한다.
  3. **GitHub에서 유지되는 저장소(미러 아님)**: GitHub API `mirror_url`이 null이고, 저장소 설명이나 README 첫머리에 미러 표기("mirror of", "read-only mirror" 등)가 없으며, 최근 2년 안에 GitHub에서 PR이나 이슈 활동이 있어야 한다. archived 저장소는 "유지"되지 않는 것으로 보고 제외하되, 제외 수를 따로 보고한다(선택 편향 점검).
- 마찰 실험(RQ3) 대상은 별도 표본이다. 언어별로 활동성(최근 1년 커밋 수)과 Scorecard 점수 구간으로 층화해 30~50개를 뽑는다(시드 고정). Scorecard의 SAST 검사로 이미 SAST를 쓰는 저장소와 쓰지 않는 저장소를 나눈다.
- 대상 코드는 **재배포하지 않는다**. 저장소 URL, 커밋 SHA, 파일 경로, 줄 범위만 공개한다.

### 4.5 라이선스 준수 정책

1. **규칙과 쿼리를 저장소에 복사하지 않는다.** 규칙 저장소 커밋 SHA와 규칙 ID 목록으로 고정하고, 사용자 환경에서 내려받는다. 특히 Semgrep Rules License는 배포를 금지한다 ✅.
2. **Semgrep 규칙 결과 공개 ⚖️**: 약관은 사용을 "내부 사업 목적"으로 제한한다. 결과 데이터(경고 수, 규칙 ID별 지표)를 공개하는 것이 이 범위에 드는지는 해석이 필요하다. 대응:
   - (a) v0.1 공개 전에 Semgrep, Inc.에 연구 목적 사용과 결과 공개 허가를 문의한다(v0.0 과제).
   - (b) **허가를 받으면**: 현행 `semgrep-rules`(고정 SHA)를 공개 결과의 주 규칙 세트로 쓴다.
   - (c) **허가를 받지 못하면(대안 경로)**: 공개 결과의 Semgrep 계열은 **라이선스 변경 전 스냅샷**(`semgrep-rules@0f5a85ce`, 2024-12-13, LGPL-2.1 + Commons Clause ✅)만 쓴다. `opengrep/opengrep-rules`는 같은 커밋에서 갈라져 archived된 사본이라 따로 쓰지 않는다(§4.3).
     - 이 스냅샷은 **2024-12에 동결된 규칙**이다. 최신 CodeQL 쿼리와 바로 비교하면 시점 불일치가 생긴다. 그래서 대안 경로에서는 두 가지 비교를 구분해 보고한다. **시점 정합 비교**: CodeQL 쿼리 팩도 2024-12 무렵 릴리스로 고정하고, 엔진은 그 시점 규칙과 호환되는 버전을 쓴다. 후보는 스냅샷 직전 릴리스인 **Semgrep v1.100.0**(2024-12-13T00:51Z, 스냅샷 커밋 09:04Z보다 앞섬 ✅)과 **CodeQL CLI v2.20.0**(2024-12-09 ✅, `github/codeql-cli-binaries` 릴리스). 실제로 오류 없이 규칙을 읽는지는 v0.0 파일럿에서 확인한다 ⚠️(실험 항목). **현행 비교**: 동결 스냅샷과 현행 CodeQL을 비교한다. 이때는 "동결 규칙"이라는 한계를 결과마다 표시한다.
     - 동결 규칙의 결론은 "현재 CI 정책"이 아니라 "2024-12 시점 공개 규칙"에 대한 결론으로 범위를 한정한다(외적 타당도 위협, §12).
     - 현행 `semgrep-rules`의 결과는 사용자가 로컬에서 재현하는 경로만 제공하고 공개하지 않는다.
   - (d) **최악의 경우(Semgrep 계열 결과를 전혀 공개할 수 없음)**: 공개 결과는 CodeQL + Bandit/gosec + grep 기준선으로 줄어든다. 이때도 RQ1(fix-sensitive recall), RQ3(마찰 측정법), RQ4(CodeQL 스위트 × 임계값 정책 공간)의 방법론적 기여는 유지된다. 반면 H4(엔진 간 조합)는 검정할 수 없게 된다. 이 시나리오를 열린 질문(§15)에 둔다.
   - (e) 공개물에는 규칙 본문이나 메시지 문구를 넣지 않고 규칙 ID만 쓴다.
   - (f) Opengrep 엔진용 다른 공개 규칙 소스가 생기는지 v0.x 동안 추적한다.
3. **CodeQL ⚖️**: 약관 원문(✅ `github/codeql-cli-binaries/LICENSE.md`)의 허용 항목은 다음과 같다.
   - (i) "Use the Software to perform academic research."
   - (ii) Open Source Codebase에 한해 "Perform analysis on the Open Source Codebase."
   - (iii) "If the Open Source Codebase is hosted and maintained on GitHub.com, generate CodeQL databases for or during automated analysis, CI, or CD."
   - 제한 조항: "To otherwise or in any other context generate any CodeQL database for or during automated analysis, CI or CD, whether as part of normal engineering processes or another context."
   - **이 프로젝트에의 적용**: 이 프로젝트는 수천 개 스냅샷의 DB를 자동 파이프라인으로 생성한다. 그래서 (i)만으로 충분하다고 단정하지 않고, **(iii)의 요건도 함께 만족하도록 대상 저장소를 거른다**(§4.4-3: GitHub에서 호스팅되고 유지되며 미러가 아님). 개인 OSS 프로젝트가 (i) "academic research"에 해당하는지는 해석 문제다. 그래서 v0.0에 GitHub에 연구 목적 사용(자동 DB 생성 규모, 결과 공개)을 문의한다.
   - CLI 바이너리는 재배포하지 않는다. Dockerfile은 사용자가 약관에 동의하고 직접 내려받는 단계를 둔다. 결과 데이터 공개를 명시적으로 금지하는 조항은 없다 ✅. 쿼리(MIT)는 저작권 표시를 유지한다.
4. **OWASP Benchmark(GPL)**: 저장소에 포함하지 않고 고정 SHA로 내려받는다. 정답 CSV에서 파생한 집계 결과만 공개한다. 테스트 케이스 코드 조각은 공개하지 않는다.
5. **CVE 데이터(CC BY 4.0: CVEfixes 데이터, GHSA, MoreFixes의 GHSA 부분)**: 파생 정답(CVE ID ↔ 저장소/커밋/위치 목록)을 배포할 때 출처 표시와 변경 사실을 `NOTICE`와 데이터 카드에 적는다. CC BY 4.0과 MIT 코드를 섞지 않도록 데이터는 `data-cards/`와 릴리스 자산으로 분리하고 CC BY 4.0으로 배포한다.
   - **제3자 코드와 개인정보 제거(수집 단계 변환)**: CVEfixes와 MoreFixes에는 제3자 소스 코드(변경 전후 파일 내용, diff, 메서드 본문)와 커밋 작성자·커밋터 이름과 커밋 메시지가 들어 있다 ✅. CVEfixes 수집 코드(`Code/collect_commits.py`, SHA `9283b50b`)의 컬럼: `commits`에 `author`, `committer`, `msg`, `file_change`에 `diff`, `diff_parsed`, `code_before`, `code_after`, `method_change`에 `code`, `signature`. MoreFixes 수집 코드(SHA `7e78f1b4`)도 같은 이름을 쓴다 ✅. 덤프의 실제 스키마가 수집 코드와 같은지는 v0.0 ingest에서 대조한다. Zenodo의 CC BY 4.0은 이 제3자 코드의 라이선스를 바꾸지 못한다. 그래서 `ingest` 단계에서 **허용 컬럼 목록(allowlist)** 방식으로 식별자(CVE ID, 저장소 URL, 커밋 SHA, 파일 경로, CWE, 공개일)만 남기고 나머지 컬럼은 버린다. 수정 위치 L은 원본 데이터의 diff가 아니라 **대상 저장소에서 직접 계산한 diff**(git CLI)로 만든다. 단위 테스트로 "ingest 산출물에 코드 본문·이메일·이름 컬럼이 없음"과 "이메일 정규식에 걸리는 값이 없음"을 검사한다.
   - 파생 정답에는 식별자와 위치(경로, 줄 범위, 함수 이름)만 넣는다.
6. **CWE**: `specs/cwe/`에 CWE 데이터 파일(4.21)을 넣는 경우 MITRE 저작권 표시와 CWE Terms of Use 전문을 함께 넣는다 ✅(약관 조건). 넣지 않고 내려받는 방식을 기본으로 하고, 파생물(SAST 적용 가능 CWE 목록, 호환 대응표)에는 CWE ID만 쓴다.
7. **SARIF 출력 정제**: 도구 SARIF에는 대상 코드 조각(`snippet`, `contextRegion`)이 들어간다. 공개 전에 코드 조각을 제거하고 위치 정보(경로, 줄, 지문)만 남긴다.
8. **LGPL 엔진(Semgrep CE, Opengrep)**: 수정 없이 외부 프로세스로 실행한다. 링크나 소스 포함은 하지 않는다.
9. `NOTICE`와 `third_party/LICENSES/`(v0.1)에 위 내용을 모은다(CWE Terms of Use 포함).

## 5. 관련 표준, 도구, 선행 연구

### 5.1 표준과 프레임워크

| 항목 | 관련성 | 확인 |
|---|---|---|
| NIST SP 800-218 SSDF v1.1(2022-02 발행 ✅) | PW.7 "Review and/or Analyze Human-Readable Code to Identify Vulnerabilities and Verify Compliance with Security Requirements" ✅. 과제 PW.7.1 "Determine whether code review … and/or code analysis (tools are used to find issues in code, either in a fully automated way or in conjunction with a person) should be used, as defined by the organization." ✅, PW.7.2 "Perform the code review and/or code analysis based on the organization's secure coding standards, and record and triage all discovered issues and recommended remediations in the development team's workflow or issue tracking system." ✅. PW.8 "Test Executable Code to Identify Vulnerabilities and Verify Compliance with Security Requirements" ✅. 이 프로젝트는 PW.7.1의 "fully automated" 코드 분석(SAST in CI)의 효과와, PW.7.2의 "triage" 부담(마찰)을 측정한다 | ✅ (NIST 공식 SSDF 표 xlsx에서 추출). **SP 800-218 Rev.1 IPD(SSDF v1.2)**: 2025-12-17 공개, 의견 수렴 2026-01-30 마감 ✅. Rev.1 최종본은 2026-11-29 기준 CSRC에서 찾지 못함(최종본 URL 404, SSDF 프로젝트 페이지는 여전히 v1.1을 정의 문서로 표기) ✅. 최종본이 나오면 PW.7 문구를 다시 대조한다 |
| NIST IR 8397, "Guidelines on Minimum Standards for Developer Verification of Software"(Black, Guttman, Okun, 2021-10) | 최소 검증 기법 11개 중 하나로 "Static code scanning to look for top bugs"(§2.3 "Use a code scanner to look for top bugs")를 권고하고, §3.6에 정적 분석 보충 설명을 둔다. 자동 검증으로 "static analysis does not report new weaknesses"를 확인하라고도 적는다 | ✅ (원문 PDF) |
| SARIF 2.1.0 + Errata 01 | 도구 출력 공통 형식, `partialFingerprints`로 경고 추적(이 프로젝트는 지문을 1차 판정에 쓰지 않는다. §8.4) | ✅ |
| CWE | 경고와 CVE의 취약점 유형 대응 | ✅ (버전과 약관은 §4.3) |
| OpenSSF Scorecard SAST 검사 | "프로젝트가 SAST를 쓰는가"를 자동 판정. 이 프로젝트는 "쓰면 얼마나 효과적인가"를 보완한다 | ✅ |
| OWASP Benchmark 스코어카드 | Youden 기반 점수 | ✅ (§4.2) |

### 5.2 선행 연구 (조사 시작점)

| 연구 | 요지 | 확인 | 이 프로젝트와의 차이 |
|---|---|---|---|
| Li et al., "Comparison and Evaluation on Static Application Security Testing (SAST) Tools for Java", ESEC/FSE 2023 (DOI 10.1145/3611643.3616262) | 합성 벤치마크에서는 잘 작동하나 실제 Java 취약점은 12.7%만 탐지, 모든 도구를 합쳐도 70.9% 미탐 | ✅ (초록) | 도구 단위. 정책과 마찰은 다루지 않음 |
| Lipp et al., "An Empirical Study on the Effectiveness of Static C Code Analyzers for Vulnerability Detection", ISSTA 2022 (DOI 10.1145/3533767.3534380) | 실제 C 프로그램 취약점의 47~80%를 놓침("miss in-between 47% and 80%") | ✅ (게재처, 초록) | C 중심. 우리는 v0.x에서 C/C++ 제외 |
| Charoenwet et al., "An Empirical Study of Static Analysis Tools for Secure Code Review", ISSTA 2024 (arXiv 2407.12241) | 취약점 도입 커밋(VCC) 기반. 단일 SAST가 52%의 VCC에서 취약 함수에 경고(초록), 여러 SAST의 경고를 합치면 함수 단위 탐지율 78%(서론: "Combining warnings from multiple SASTs can achieve a higher vulnerability detection rate, i.e., 78% at the function level"). 초록에는 "22% of VCCs remain undetected"로 표현 | ✅ (초록, 서론, 결과 절. 52%는 Flawfinder의 시나리오 S5 "1Fn-Any", 78%는 다섯 도구 합집합 541 VCC. 시나리오 정의는 Table 4, 도구별 탐지율은 Figure 3) | 코드 리뷰 시점 평가는 같은 방향. 우리는 정책 공간과 마찰(차단)을 추가. VCC 데이터는 Zenodo 10.5281/zenodo.12653656, CC BY 4.0 ✅(H5 후보, §6.6) |
| Johnson et al., "Why Don't Software Developers Use Static Analysis Tools to Find Bugs?", ICSE 2013 (DOI 10.1109/ICSE.2013.6606613) | 개발자 인터뷰. 오탐과 경고 표시 방식이 장애물 | ✅ (게재처) / 🔎 (세부 내용) | 마찰 개념의 근거 |
| Sadowski et al., "Tricorder", ICSE 2015; "Lessons from Building Static Analysis Tools at Google", CACM 2018 | 유효 오탐 정의, "Not useful" 피드백 운영. Tricorder: 코드 리뷰 분석은 유효 오탐 < 10%, not-useful rate ≥ 10%면 보호 관찰, > 25%면 끌 수 있음, 10%는 Coverity 등과 같은 기준(각주) | ✅ (Tricorder 원문 PDF. CACM 2018 원문은 자동 접근 차단으로 미열람) | 내부 피드백 데이터가 없는 공개 환경에서 대리 지표로 대체. **10% 기준은 그림의 참고선으로만 쓰고, 판정 규칙이나 λ의 근거로 쓰지 않는다**(정의가 다름, §1) |
| Bhandari et al., "CVEfixes", PROMISE 2021 (DOI 10.1145/3475960.3475985) | CVE 수정 커밋 자동 수집 | ✅ (DOI, README) | 정답 데이터 출처 |
| Akhoundali et al., "MoreFixes: A Large-Scale Dataset of CVE Fix Commits Mined through Enhanced Repository Discovery", PROMISE 2024 (DOI 10.1145/3663533.3664036) | CVEfixes 확장, 수집 범위 확대 | ✅ (DOI, 게재처) | 정답 데이터 출처 |
| Chen et al., "DiverseVul", RAID 2023 (arXiv 2304.00409) | 기존 데이터셋 취약 함수 레이블을 수동 표본 검증. DiverseVul 60%, CVEfixes·BigVul·CrossVul 합집합보다 24%p 정확(서론) | ✅ (게재처, 서론) | **CVEfixes 레이블 잡음의 1차 근거**(§6.5) |
| Ding et al.(PrimeVul), "Vulnerability Detection with Code Language Models: How Far Are We?", ICSE 2025, DOI 10.1109/ICSE55347.2025.00038 (arXiv 2403.18624) ✅ | Table I에 Chen et al. 수치 재인용: BigVul 25.0%, CrossVul 47.8%, **CVEFixes 51.7%**, DiverseVul 60.0% | ✅ (Table I과 각주 "Refers to label accuracy numbers in Chen et al.". 게재처·저자는 arXiv 주석과 Crossref) | 데이터셋별 수치의 출처 |
| Croft et al., "Data Quality for Software Vulnerability Datasets", ICSE 2023 (arXiv 2301.05456) | "20-71% of vulnerability labels to be inaccurate". Big-Vul 표본 정확도 0.543(n=70, Table III). Table IV의 Big-Vul 오류 유형: Irrelevant 25%, Cleanup 28.1%, Inaccurate 46.9% | ✅ (초록, Table III/IV) | 레이블 잡음 대응(§6.5)의 근거. 이전 판의 "Big-Vul 유효 레이블 약 25%"는 출처를 잘못 연결한 것이었다(25.0%는 Chen et al.의 정확도 수치, 25%는 Croft et al.의 오류 유형 비율) |
| Fan et al., Big-Vul, MSR 2020 | C/C++ CVE-커밋 데이터셋 | 🔎 | 관련 데이터셋(비범위) |

**레이블 잡음 수치 해석 주의**: 위 정확도 수치는 주로 **C/C++ 함수 단위** 레이블(수정 커밋이 바꾼 함수를 "취약 함수"로 보는 방식)에 대한 것이다. 이 프로젝트는 **커밋 단위**이고 Python/JS가 대상이므로 수치를 그대로 옮길 수 없다. 다만 같은 수집 방식(NVD 참조 → 수정 커밋)을 쓰는 CVEfixes에 상당한 잡음이 있을 수 있다는 근거로는 충분하다. 그래서 사람 검증 하위 집합을 공동 1차 보고로 둔다(§6.5).

⚠️ v0.1에서 체계적 문헌 조사(검색식, 포함/제외 기준 기록)를 하고 이 표를 확정한다. 특히 "CI 정책 단위 평가"와 "경고 기반 개발자 마찰 정량화" 선행 연구를 찾는다.

## 6. 정답(평가) 데이터 구성

정답은 세 종류로 구성한다.

```
G1  CVE 정답: (CVE, 저장소, 취약 커밋 V⁻, 수정 커밋 V⁺, CWE, 수정 위치 L, 줄 대응 map) → RQ1, RQ2(잔존 경고)
G2  합성 정답: OWASP Benchmark 테스트 케이스별 (범주/CWE, 실제 취약 여부)       → RQ2(TPR/FPR)
G3  마찰 정답: PR 재생 표본 + 경고 표본의 사람 판정(TP / FP / 비보안 가치)       → RQ2(P̂), RQ3
```

### 6.1 G1: CVE 수정 커밋 정답

1. **수집**: CVEfixes(v0.1), MoreFixes(v0.2), Project KB(v0.3)에서 (CVE, repo, fix_commit, CWE)를 가져온다. GHSA의 `references`로 교차 확인한다.
2. **필터**(각 단계에서 탈락 수를 기록해 데이터 카드에 공개):
   - 저장소가 §4.4의 세 조건(OSI 허용 목록, V⁻ 시점 라이선스, GitHub에서 유지되는 비미러 저장소)을 만족한다.
   - 수정 커밋이 대상 언어 소스 파일을 하나 이상 수정한다. 테스트, 문서, 빌드 파일만 바꾼 커밋은 제외한다.
   - 수정 커밋이 정확히 하나의 부모를 가진다(머지 커밋 제외). V⁻ = 부모, V⁺ = 수정 커밋.
   - 뒤섞인(tangled) 커밋을 거른다. 대상 언어 파일 변경이 N개(기본 10개) 이하여야 한다. 민감도 분석으로 N을 바꿔 본다.
   - CWE가 "정적 분석으로 원리상 찾을 수 있는" 집합에 속한다. 예: CWE-78/79/89/22/94/502/611/918/327/798. 이 **SAST 적용 가능 CWE 목록**은 사람이 사전에 정해 고정한다. 그 밖의 CWE는 따로 집계한다(전체 대비 비율 보고).
   - 한 CVE에 수정 커밋이 여러 개이면 v0.1은 제외하고, v0.3에서 "누적 수정" 방식으로 다룬다.
3. **수정 위치 L과 줄 대응 map**: 수정 diff(git CLI, 이름 변경 추적 `-M`, 공백 변경 무시 옵션은 쓰지 않음)를 대상 저장소에서 직접 계산한다.
   - L_c(V⁻ 좌표): **삭제·변경된 줄**과 그 줄을 포함하는 **함수**. 줄만 추가된 수정(예: 검증 코드 삽입)은 추가 위치 바로 앞뒤의 V⁻ 줄과 둘러싼 함수를 L로 쓴다.
   - **줄 대응 함수 map_c: V⁻ 줄 → V⁺ 줄 집합**을 diff hunk로 정의한다.
     - hunk 밖의 줄: 누적 오프셋으로 대응하는 V⁺ 줄 하나.
     - hunk 안에서 삭제·변경된 줄: **그 hunk의 V⁺ 쪽 줄 범위 전체**(교체된 줄들). V⁺ 쪽이 비어 있으면(순수 삭제) 삭제 지점 바로 앞뒤의 V⁺ 줄.
     - 파일 이름이 바뀌면 새 경로로 대응한다. 파일이 삭제되면 대응 없음(빈 집합).
   - 함수 단위 대응: V⁻ 함수 f의 대응은 V⁺에서 **같은 정규화 이름(클래스/모듈 경로 포함)**의 함수다. 없으면 map_c(f의 줄)을 포함하는 V⁺ 함수로 대신한다.
   - 함수 경계는 언어별 파서로 계산한다. 후보 tree-sitter(`tree-sitter/tree-sitter`, `py-tree-sitter`, 문법 `tree-sitter-python`·`-javascript`·`-typescript`·`-java`·`-go`)는 모두 MIT ✅.
   - map_c는 Recall_fix와 잔존 판정(§7.1), PR 재생의 신규 경고 판정(§7.3)에 **공통으로** 쓴다(§8.4).
4. **사람 검증(표본)**: 언어별로 무작위 **200건**을 사람이 검토한다(목표: 비율 p≈0.5에서 95% CI 반폭 ≈ ±6.9%p. 1.96·√(0.25/200) ≈ 0.069. 비교: 100건이면 ±9.8%p). 판정 항목은 다음과 같다.
   - (a) 커밋이 실제로 그 CVE의 수정인가.
   - (b) L이 취약점 위치를 덮는가.
   - (c) CWE가 맞는가.
   - (d) **L 정밀도**: L의 변경 줄 중 보안 수정과 직접 관련된 줄(L_core)의 비율. 비보안 변경(리팩터링, 포맷, 테스트)이 L을 부풀리는 정도를 측정하고, 검증 하위 집합에서는 L_core 기준 지표도 함께 낸다.
   - 판정자는 도구 결과를 보지 않은 상태에서 판정한다(G1 검증은 도구 실행 전에 끝낸다).
   - 검증 결과로 자동 필터의 정밀도 v̂를 추정하고 보고한다. 선행 연구가 같은 계열 데이터셋(CVEfixes 포함)의 레이블 잡음을 보고했기 때문이다(§5.2).
5. **분할**: `dev`(규칙 매칭 로직과 CWE 대응표 조정용, 20%)와 `test`(보고용, 80%)로 나눈다. 프로젝트 단위로 나눠 같은 저장소가 양쪽에 들어가지 않게 한다. 사람 검증 표본은 test에서 뽑는다.
6. **시간 홀드아웃(봉인)**: (v0.1 구현 상태: 봉인 **메커니즘**만 있다. 입력 데이터셋 안에서 공개일로 나누므로 CVEfixes v1.0.8만 쓰면 봉인 대상은 0건이다. MoreFixes·GHSA를 봉인 대상 소스로 읽는 부분은 미구현이다. 구현 검토 m-12.) v1.0 이후 LLM 탐지기 평가와 규칙 누수 점검을 위해, MoreFixes 2026-06-20 덤프와 GHSA에서 **공개일이 2026-01-01 이후인 CVE**를 v0.1 착수 시점에 분리한다. 이 집합은 개발과 보고에 쓰지 않는다. 공개 저장소에는 CVE ID의 솔트 해시 목록만 커밋해 봉인 시점을 증명한다(솔트는 공개 시점까지 비공개). LLM은 각 모델의 학습 컷오프 이후 공개된 부분집합으로만 평가한다는 원칙을 미리 적어 둔다. 참고로 CVEfixes v1.0.8은 2024-07-23까지의 CVE만 담는다 ✅.

### 6.2 G2: 합성 정답

- OWASP Benchmark의 정답 CSV(테스트 케이스, 범주, 실제 취약 여부, CWE)를 그대로 쓴다. 도구 경고는 테스트 케이스 파일 단위로 매칭하고, 범주는 **경고의 CWE가 테스트 케이스의 CWE와 같거나 CWE 대응표상 호환될 때**만 일치로 본다(공식 스코어카드 규칙 ✅: CWE 정확 일치 + 564←89, CodeQL 등의 328←327 예외, §4.2). 이 경우 cwe 매칭은 §6.4의 `family`가 아니라 **BenchmarkUtils와 같은 strict + 예외 목록**을 쓴다. 공식 점수와 비교할 수 있게 하기 위해서다.
- 공식 BenchmarkUtils 결과와 우리 채점기 결과를 같은 SARIF로 교차 검증한다(차이가 있으면 원인을 문서화).

### 6.3 G3: 마찰 정답 (PR 재생 + 사람 판정)

1. **PR 재생 표본**: §4.4 마찰 표본 저장소마다 최근 기간(예: 2025-01~2026-06)의 기본 브랜치 머지 커밋 또는 PR 머지 지점을 최대 M개(기본 200) 뽑는다. 각 지점에서 (base, head)를 정하고 정책을 base와 head에 각각 실행한다. **신규 경고**는 base→head diff의 줄 대응 map(§6.1-3과 같은 정의)으로 판정한다(§7.3, §8.4). 지문 비교는 민감도 분석으로만 쓴다.
2. **판정 단위는 경고다(정책 단위가 아니다)**: 차단 집합은 정책마다 다르다. 그래서 정책마다 PR을 따로 뽑아 판정하면 판정 비용이 |Π|에 비례한다. 대신 다음처럼 한다.
   - **경고 풀**: 모든 정책이 낼 수 있는 경고의 합집합(가장 넓은 설정의 신규 경고 전체 + V⁺ 잔존 경고 전체)을 하나의 풀로 만든다. 경고는 (도구, 규칙 ID, 위치, 스냅샷)으로 식별하므로 여러 정책이 같은 경고를 공유한다.
   - **층화 표본을 한 번 판정**: 층 h = (도구 × 공통 심각도 등급 × 언어)로 나누고 층마다 n_h개를 무작위로 뽑는다. 희귀 층(예: critical)은 과대 표집하고 가중치로 보정한다.
   - **각 정책의 지표는 판정된 경고 레이블에서 결정론적으로 계산**한다(§7.3). 판정되지 않은 경고는 층별 추정 확률 p̂_h로 다중 대치(multiple imputation, M=50회)한다. 따라서 판정 비용은 정책 수와 무관하다.
   - **표본 크기**: 층별 TP-sec 비율의 95% CI 반폭을 ±10%p 이하로 맞추려면 층당 n_h ≥ 96이 필요하다(p=0.5 기준, 1.96·√(0.25/96) ≈ 0.10). v0.2의 층 수를 12개 이하로 제한해 총 판정량을 약 1,200건 이하로 잡는다. 실제 층 수와 n_h는 v0.0 규모 산정(§13) 후 사전 등록에 고정한다.
3. **판정 클래스**: 판정자는 경고마다 세 가지 중 하나로 판정한다.
   - `TP-sec`: 실제로 악용 가능하거나 보안 결함으로 볼 만하다.
   - `FP`: 규칙이 가정한 조건이 성립하지 않는다(예: 이미 정제된 입력, 도달 불가 코드, 테스트 코드).
   - `NB`(Non-blocking value): 보안 결함은 아니지만 고칠 가치가 있다(하드닝, 코드 품질). 기본 분석에서는 **마찰 계산에서 차단 정당성이 없는 경우로 본다.** 정밀도와 마찰 **양쪽 모두**에서 NB를 정당한 경고로 보는 민감도 분석을 함께 보고한다(§7.3).
4. **맹검(blinding)**: 판정 도구는 **도구 이름, 규칙 ID, 규칙 메시지, 심각도, 정책, 스냅샷 종류(V⁻/V⁺/base/head)**를 숨긴다. 판정자에게는 경고 위치, 주변 코드, 경고가 주장하는 CWE 범주(공통 문구로 바꾼 것)만 보여 준다. 판정 순서는 무작위로 섞는다.
5. **판정 가이드와 일치도**: `docs/triage-guide.md`(v0.2)에 판정 기준을 예시와 함께 적는다.
   - **P̂, eFPR, FBR를 "확정치"로 공개하려면** 표본의 20% 이상을 두 사람이 독립 판정해야 한다. 이 조건을 채우기 전의 1인 판정 결과는 모든 표와 그림에 **"예비(preliminary, 1인 판정)"**로 표시한다.
   - 일치도는 Cohen's κ와 함께 **클래스 유병률, PABAK, Gwet's AC1**을 보고한다. 클래스 불균형이 심하면 κ가 낮게 나오는 역설이 있기 때문이다. 목표는 κ ≥ 0.7 또는 AC1 ≥ 0.7이다.
   - 불일치는 조정 기록과 함께 해소한다. 판정자가 가설 작성자이기도 한 한계(1인 시작)는 §12에 적는다.
6. **0-day 가능성**: 판정 중 실제 미공개 취약점으로 보이는 경고(`TP-sec`이면서 공개 권고문이 없음)는 공개 데이터에서 위치를 가리고 §11.3 절차를 따른다.

### 6.4 경고 ↔ 정답 매칭 규칙

경고 a = (도구, 규칙 ID, 파일, 시작 줄, 끝 줄, CWE 집합, 심각도, 신뢰도). 규칙 메타데이터에 CWE가 없으면 CWE 집합은 빈 집합이다.

- **위치 일치** loc(a, L):
  - `line`: a의 줄 범위가 L의 변경 줄과 겹친다(±k줄, 기본 k=0. k=3 민감도).
  - `func`: a가 L의 함수 안에 있다.
  - `file`: a가 L의 파일 안에 있다(보조, 느슨한 기준).
- **유형 일치** cwe(a, c):
  - `strict`: CWE(a) ∩ {CWE(c)} ≠ ∅.
  - `family`: CWE 계층에서 조상/자손 관계(고정 CWE 버전의 ChildOf 관계, 깊이 ≤ 2)이거나 사전에 정한 호환 대응표에 있다.
  - `any`: 유형 무시(보조).
- 기본 보고 기준은 **(func, family)**다. 모든 지표는 (line|func|file) × (strict|family|any) 9개 조합으로 민감도 표를 함께 낸다.
- **V⁺ 쪽 위치 일치** loc⁺(b, c): V⁺의 경고 b가 map_c(L_c)(줄 기준) 또는 L_c 함수의 V⁺ 대응 함수(함수 기준) 안에 있다. 파일 기준은 대응 파일 안에 있는지로 본다. V⁺ 좌표에서 L_c를 직접 쓰지 않는다(L_c는 V⁻ 좌표다).
- **우연 일치 통제**: func·file 기준은 경고 밀도가 높은 도구에 유리하다. 그래서 모든 Recall을 치환 기준선(B1, §8.3)의 우연 수준과 함께 보고한다(§7.1).

### 6.5 레이블 잡음 대응

- **선행 보고**: 같은 수집 방식의 데이터셋에서 함수 단위 레이블 정확도가 낮게 보고되었다. CVEfixes 51.7%, CrossVul 47.8%, BigVul 25.0%(Chen et al. 수치, PrimeVul Table I 재인용 ✅). Big-Vul 표본 정확도 0.543(Croft et al., n=70 ✅). 이 수치는 C/C++ 함수 단위 기준이라 이 프로젝트(커밋 단위, Python/JS)에 그대로 적용할 수 없다. 그러나 주 소스인 CVEfixes도 잡음 위험이 크다는 근거로 본다.
- 사람 검증 표본(§6.1-4, 언어별 200건)에서 "유효 CVE 수정" 비율 v̂를 추정하고 CI와 함께 보고한다.
- **공동 1차 보고**: 재현율과 잔존 지표는 (a) 자동 필터를 통과한 전체 test 세트와 (b) 사람이 유효하다고 검증한 하위 집합 **둘 다를 1차 결과**로 나란히 보고한다. 가설 판정(§2.2)도 두 집합에서 각각 한다. 두 결과가 다르면 (b)를 우선 해석하되 (a)와의 차이를 잡음 효과로 논의한다.
- 잡음 보정 추정(v0.5 선택): 유효하지 않은 항목에서도 탐지가 일어날 확률을 검증 표본에서 추정해 보정한 재현율 Recall_adj를 추가한다.

### 6.6 취약점 도입 커밋(VCC) 정답 (H5용, 보류)

- CVEfixes와 MoreFixes는 **수정 커밋**만 제공한다. diff 범위 정책의 탐지율(H5)을 재려면 취약점을 **도입한** 커밋이 필요하다.
- 후보: (a) Charoenwet et al.(ISSTA 2024)의 VCC 데이터(815 VCC, C/C++). Zenodo 10.5281/zenodo.12653656에 CC BY 4.0으로 공개되어 있다 ✅. 그러나 C/C++라 v0.x 범위 밖이다. (b) SZZ 계열 알고리즘(V-SZZ 등)으로 자동 추정하고 사람 검증 표본으로 정확도를 측정한다.
- VCC 소스와 그 검증 방법을 확정하기 전까지 **H5는 보류**하고 판정 규칙을 등록하지 않는다. diff 범위 정책의 마찰 지표(Alerts per PR 등)는 VCC 없이도 측정하므로 RQ3/RQ4에는 포함한다. 다만 diff 정책의 탐지율은 "full 스캔 결과를 V⁻의 변경 파일로 제한한 근사"로만 보고하고, 이것이 도입 시점 탐지율이 아님을 명시한다.

## 7. 평가 지표 정의

표기: 정책 π. CVE 정답 집합 C. CVE c마다 V⁻_c, V⁺_c, 수정 위치 L_c(V⁻ 좌표), 줄 대응 map_c(§6.1-3). 정책 π가 버전 V에서 낸 (필터 후) 경고 집합 A_π(V). 경고 a의 도구 tool(a), 규칙 rule(a). 매칭 함수 match(a, c) = loc(a, L_c) ∧ cwe(a, c), V⁺ 쪽 매칭 match⁺(b, c) = loc⁺(b, c) ∧ cwe(b, c) (§6.4).

### 7.1 탐지율과 잔존 (RQ1, RQ2b)

"수정 후 잔존"은 **하나의 정의**로만 판정한다. 경고 지문(줄 텍스트 해시 등)은 쓰지 않는다. 수정 커밋은 대개 경고가 가리키는 바로 그 줄을 고친다. 그래서 지문을 쓰면 같은 규칙이 같은 싱크에서 계속 울려도 "사라짐"으로 잘못 집계된다(검토 R-01).

- **V⁻ 매칭 경고**: M⁻_c = {a ∈ A_π(V⁻_c) : match(a, c)}
- **개별 경고의 잔존**: a ∈ M⁻_c가 잔존한다 ⟺ ∃ b ∈ A_π(V⁺_c) : tool(b) = tool(a) ∧ rule(b) = rule(a) ∧ match⁺(b, c)
  - 즉 **같은 도구의 같은 규칙**이 수정 후 코드의 **대응 위치**(map_c로 옮긴 줄, 또는 대응 함수)에서 같은 유형으로 계속 울리면 잔존이다. 줄 텍스트가 바뀌었는지는 묻지 않는다.
- **위치 탐지**: Det_loc(π, c) = 𝟙[M⁻_c ≠ ∅], **Recall_loc(π)** = (1/|C|) Σ_c Det_loc(π, c)
- **수정 민감 탐지**: Det_fix(π, c) = 𝟙[∃ a ∈ M⁻_c : a가 잔존하지 않음], **Recall_fix(π)** = (1/|C|) Σ_c Det_fix(π, c)
- **잔존 탐지**: Res(π, c) = Det_loc(π, c) ∧ ¬Det_fix(π, c) (매칭된 경고가 **모두** 잔존), **Residual Alert Rate RAR(π)** = (1/|C|) Σ_c Res(π, c)
- **항등식**: Recall_loc = Recall_fix + RAR. 세 지표는 같은 정의에서 나오므로 항상 맞아떨어진다. 이전 판의 "Fixed-version FP Rate"는 RAR로 대체했다. 분모가 CVE 수이므로 FP 비율이 아니라 **CVE 단위 잔존 비율**이다.
- **Persistence Ratio** Pers(π) = RAR / Recall_loc (Recall_loc > 0일 때). 위치는 맞지만 수정과 무관하게 계속 울리는 탐지의 비중이다(H2).
- **잔존 경고의 해석**: 잔존은 (i) 규칙이 수정과 무관한 패턴을 잡았거나, (ii) 수정이 불완전했거나, (iii) 수정이 규칙이 모르는 방식(예: 커스텀 정제 함수)이었다는 뜻일 수 있다. 잔존 경고 표본을 사람이 판정해 (i)~(iii) 비율을 보고한다(G3 풀에 포함).
- **지문 민감도 분석**: SARIF `partialFingerprints`(CodeQL `primaryLocationLineHash` ✅. 줄 텍스트 기반 롤링 해시라 수정이 줄을 바꾸면 값이 바뀐다 ✅, §8.4)와 자체 지문(규칙 ID + 정규화 줄 텍스트 + 함수 이름)으로 같은 지표를 다시 계산해 차이를 보고한다. 1차 지표는 아니다.
- **우연 수준 대비 초과 재현율**: Excess_loc(π) = Recall_loc(π) − E[Recall_loc^perm(π)]. E[·]는 치환 기준선 B1(§8.3)의 기대값이다. 모든 Recall 표에 우연 수준을 함께 싣는다.
- **규칙 선행 재현율(누수 통제, 공동 1차)**: 경고 a마다 규칙 생성일 born(a)를 붙인다. born(a)는 규칙 파일(Semgrep YAML, CodeQL `.ql`)이 규칙 저장소에 처음 추가된 커밋 날짜다(`git log --follow --diff-filter=A`). CVE 공개일 pub(c)(NVD/GHSA)와 비교한다.
  - Det_fix^pre(π, c)는 born(a) < pub(c)인 경고 a만으로 계산한 Det_fix다. **Recall_fix^pre**를 Recall_fix와 함께 **공동 1차 지표**로 보고한다.
  - **생성일·공개일 미상**: 매칭된 경고의 born이나 CVE의 pub를 모르면 그 CVE는 "미탐"이 아니라 **미상**이다. 미상이 하나라도 있으면 Recall_fix^pre 점추정을 "측정 불가"로 두고, 미상을 미탐으로 본 하한과 탐지로 본 상한, 미상 CVE 수를 보고한다(구현 검토 M-07). Semgrep 규칙 ID는 `--no-rewrite-rule-ids`로 규칙 파일의 ID 그대로 받고, 접두사가 붙은 ID는 알려진 ID로 되돌려 born·누수·심각도가 같은 키를 쓰게 한다(구현 검토 M-06).
  - **픽스처 누수 표시**: 규칙의 테스트 파일(Semgrep: 규칙 YAML과 **같은 디렉터리의 같은 이름, 다른 확장자** 파일. 예 `python/lang/security/audit/conn_recv.yaml` ↔ `conn_recv.py` ✅. CodeQL: `<lang>/ql/test/` 아래 `query-tests`, `library-tests`, `experimental` 등 ✅)에 (i) 해당 CVE ID 문자열이 있거나, (ii) 대상 저장소 이름이 있거나, (iii) V⁻의 L_c 코드와 정규화 후 연속 3줄 이상 일치하는 부분이 있으면 그 탐지를 `fixture-leak`으로 표시한다. 표시된 탐지를 뺀 재현율도 보고한다.
  - 규칙 파일이 이동·분할되면 생성일이 잘못될 수 있다. 표본 100건을 사람이 확인해 오류율을 보고한다.
- CWE별, 언어별, 프로젝트별로 분해한다. 프로젝트 하나가 CVE를 많이 가지면 지표를 지배하므로 **프로젝트 가중 재현율**(프로젝트별 재현율의 평균)을 함께 보고한다.

**골든 테스트(v0.1 필수)**: 작은 합성 저장소로 다음 경계 사례의 기대값을 고정한다.

| 사례 | V⁻→V⁺ 변화 | 기대 판정 |
|---|---|---|
| G-1 수정이 경고 줄을 고치고 경고가 사라짐 | 싱크 호출 인자를 정제 함수로 감쌈, 규칙 미발화 | Det_fix = 1 |
| G-2 수정이 경고 줄을 고쳤지만 같은 규칙이 계속 울림 | 같은 줄을 바꿨으나 규칙이 정제 함수를 모름 | Res = 1 (지문 방식이면 Det_fix = 1로 잘못 판정되는 사례) |
| G-3 경고 줄이 hunk 위쪽 삽입으로 아래로 이동 | 줄 번호만 바뀜, 같은 규칙 발화 | Res = 1 |
| G-4 함수 이름 변경 + 같은 규칙 발화 | 함수 이름 바뀜 | Res = 1 (map_c 줄 대응으로 잡힘) |
| G-5 파일 이름 변경 + 수정 | `git -M` 이름 변경 | 새 경로로 대응 |
| G-6 순수 삭제(취약 함수 삭제) | 함수 제거 | 대응 없음 → Det_fix = 1 |
| G-7 다른 규칙이 대응 위치에서 새로 발화 | 규칙 A 사라짐, 규칙 B 발화 | Det_fix = 1(규칙 A 기준), 규칙 B는 신규 경고로 따로 집계 |
| G-8 매칭 경고 2개 중 1개만 잔존 | — | Det_fix = 1 |

### 7.2 오탐률과 정밀도 (RQ2)

**(a) 합성 벤치마크 (G2)**: 범주 k마다 TP_k, FN_k, FP_k, TN_k(테스트 케이스 단위)

- TPR_k = TP_k / (TP_k + FN_k), FPR_k = FP_k / (FP_k + TN_k)
- **J_k = TPR_k − FPR_k** (Youden 지수), **Score = 100 · (1/K) Σ_k J_k** (OWASP 방식, 범주 동일 가중)
- 정밀도 Prec_k = TP_k / (TP_k + FP_k)도 함께 보고한다(Youden은 정밀도를 보여 주지 않기 때문이다).

**(b) 실제 코드: 수정 후 잔존 (G1)**: §7.1의 RAR과 Persistence Ratio를 쓴다. 잔존이 곧 오탐은 아니므로(§7.1 해석) 사람 판정으로 나눈 비율을 함께 보고한다.

**(c) 실제 코드: 경고 밀도와 표본 정밀도 (G3)**

- **Alert Density** = |A_π(V)| / KLOC(V). KLOC는 대상 언어의 비주석·비공백 줄 기준(측정 도구는 ⚠️ 선정 필요).
- **추정 정밀도 P̂(π)**: 경고 풀(§6.3-2)의 판정 결과로 계산한다. 정책 π의 경고 집합 A_π를 층 h로 나눈다. N_{π,h}는 A_π 중 층 h의 경고 수, n_{π,h}는 그중 판정된 수, t_{π,h}는 판정된 것 중 TP-sec 수다.
  - P̂(π) = Σ_h (N_{π,h} / N_π) · p̂_{π,h}, p̂_{π,h} = t_{π,h} / n_{π,h}
  - 분산: Var(P̂) = Σ_h (N_{π,h} / N_π)² · p̂_{π,h}(1 − p̂_{π,h}) / (n_{π,h} − 1) · (1 − n_{π,h} / N_{π,h})
  - n_{π,h}가 작은 층(< 20)은 같은 도구·등급의 전체 풀 추정치 p̂_h로 대신하고 그 사실을 표시한다. 단일 층 보고에는 Wilson 95% 구간을 쓴다.
- **추정 유효 오탐률** eFPR(π) = 1 − P̂(π). Sadowski et al.의 "유효 오탐"을 공개 환경에서 사람 판정으로 근사한 값이다. 개발자 행동 대신 판정자 판단을 쓴다는 한계를 명시한다.
- NB 민감도: NB를 TP로 본 P̂^NB도 보고한다.

### 7.3 개발자 마찰 (RQ3)

PR 재생 표본 R. PR r마다 base→head 줄 대응 map_r(§6.1-3과 같은 정의).

- **신규 경고**: N_π(r) = {a ∈ A_π(head_r) : ∄ b ∈ A_π(base_r) : tool(b) = tool(a) ∧ rule(b) = rule(a) ∧ line(a) ∈ map_r(line(b))}. 같은 규칙이 대응 위치에서 이미 울리던 경고는 PR이 그 줄을 고쳤더라도 신규가 아니다(지문 방식의 오판을 피함).
- 정책의 차단 함수 block_π(a) ∈ {0,1}(심각도/신뢰도 임계값, §8.2). 차단 경고 B_π(r) = {a ∈ N_π(r) : block_π(a) = 1}.

| 지표 | 정의 |
|---|---|
| **Alerts per PR** | (1/\|R\|) Σ_r \|N_π(r)\|. 중앙값과 p95도 보고 |
| **PR Block Rate (BR)** | (1/\|R\|) Σ_r 𝟙[B_π(r) ≠ ∅] |
| **Block Precision P̂_blk** | ∪_r B_π(r)에 대해 §7.2(c)와 같은 층화 추정 |
| **False Block Rate (FBR)** | 차단된 PR 중 **차단 경고에 TP-sec이 하나도 없는** PR의 비율. unjust_π(r) = ∏_{a∈B_π(r)} 𝟙[label(a) ≠ TP-sec]. 판정되지 않은 경고의 label은 층별 p̂_h로 다중 대치(M=50)한다. 같은 PR 안의 같은 규칙 경고는 상관이 크므로 (PR, 규칙) 묶음당 레이블 하나를 뽑는 변형을 민감도 분석으로 함께 낸다. 대치 간 분산과 클러스터 부트스트랩 분산은 Rubin 규칙으로 합친다 |
| **False Blocks per 100 PRs (FB/100)** | 100 · BR · FBR. 팀이 체감하는 "근거 없는 차단" 빈도 |
| **CI Overhead** | Δt(π, r) = 정책을 **실제 구성으로** 실행한 벽시계 시간(분석 + DB 생성). 사후 필터가 아니라 §8.1의 시간 측정 하위 표본에서 정책별로 따로 실행해 얻는다. 중앙값, p95. 참조 하드웨어에서 측정 |
| **Suppression Density** | 대상 저장소의 현재 HEAD에서 도구별 억제 주석 수 / KLOC. 채굴 토큰(✅ 각 도구 문서): Semgrep `nosemgrep`(규칙 지정 `nosemgrep: <namespace.rule-id>`, 레거시 `nosem`은 deprecated), Bandit `# nosec`(테스트 지정 `# nosec B602, B607`), gosec `#nosec G402`와 **`//gosec:disable G101`**. CodeQL은 언어별 `AlertSuppression.ql`(`@kind alert-suppression`)이 주석 안의 `lgtm[...]`와 `codeql[...]`을 억제 표시로 인식한다 ✅(`github/codeql` `shared/util/codeql/util/suppression/AlertSuppression.qll`). 그래서 `codeql[<query-id>]`와 레거시 `lgtm[<query-id>]`도 집계한다. 이미 SAST를 쓰는 저장소(Scorecard 기준)와 쓰지 않는 저장소를 비교한다 |
| **Suppression-weighted Rule Friction** | 규칙 ρ마다 억제 주석이 그 규칙 ID를 명시한 횟수. 공개 저장소에서 개발자가 실제로 끈 규칙을 보여 주는 관찰 지표다(규칙 ID가 명시된 억제만 집계) |

**FBR 퇴화 대비**: 일반 PR의 신규 경고에서 TP-sec은 드물 것으로 예상된다. 그러면 대부분 정책에서 FBR ≈ 1이 되고 FB/100은 사실상 BR과 같아진다. 그래서 다음을 함께 보고한다.
- 사전 규칙: 정책의 과반수에서 FBR의 95% CI 하한 > 0.9이면 "FBR 퇴화"로 선언한다. 이때 RQ4의 1차 마찰 축을 **BR**로 바꾸고, Block Precision을 2차 축으로 둔다.
- 퇴화와 상관없이 (BR, Recall_fix) 경계와 (1 − P̂_blk, Recall_fix) 경계를 항상 함께 그린다.
- NB 민감도: NB를 정당한 차단으로 본 FBR^NB와 FB/100^NB도 보고한다.

### 7.4 정책 트레이드오프 (RQ4)

- 정책 공간 Π에서 각 π를 점 (x, y) = (FB/100, Recall_fix)로 놓는다. FBR 퇴화 시 x = BR(§7.3).
- **두 축의 모집단이 다르다**: y는 CVE 스냅샷(E1), x는 별도의 마찰 표본 저장소(E3)에서 나온다. 같은 정책이라도 두 모집단의 코드 특성이 다르므로, 이 경계는 "같은 코드에서의 트레이드오프"가 아니라 **"CVE 집합에서의 탐지력과 일반 PR 흐름에서의 마찰을 나란히 놓은 것"**으로 해석한다(§12). 보조 분석으로, CVE 저장소 중 마찰 표본 조건도 만족하는 저장소의 PR 흐름에서 x를 다시 계산한 **동일 모집단 경계**를 v0.4에 낸다.
- **파레토 경계** F = {π ∈ Π : ∄ π′ ∈ Π, x(π′) ≤ x(π) ∧ y(π′) ≥ y(π)이고 적어도 하나는 엄격}. 경계 소속의 불확실성은 부트스트랩 반복마다 경계를 다시 계산해 정책별 "경계 소속 확률"로 보고한다.
- **정책 효용** U_λ(π) = Recall_fix(π) − λ · FB/100(π) / 100. λ는 "근거 없는 차단 1회가 놓친 CVE 몇 건만큼 나쁜가"를 나타내는 가중치다. λ를 직접 정해 주는 공개 수치는 없다(Tricorder의 10%는 오탐률 운영 기준이지 차단 비용 대비 미탐 비용이 아니다, §1). 그래서 λ ∈ {0.01, 0.1, 1}처럼 범위로 보고하고, 각 λ에서 최적 정책이 바뀌는 지점을 보여 준다.
- **조합 이득** ΔRecall_union(π₁, π₂) = Recall_fix(π₁ ∪ π₂) − max(Recall_fix(π₁), Recall_fix(π₂)). 마찰 쪽 ΔFB도 같은 방식으로 계산한다(H4).
- **Marginal Recall per Friction**: 경계 위 인접 정책 사이의 Δy/Δx. 무릎점을 찾는다(H3).

### 7.5 합성-실제 일치 (RQ5, H1)

- 단위는 §2.2의 (도구·스위트, CWE 범주) 셀이다. 셀별 x = OWASP 범주 Youden J_k, y = 해당 CWE의 Recall_fix.
- Spearman ρ와 Kendall τ를 보고한다. CI는 CVE(프로젝트 군집)와 OWASP 테스트 케이스를 동시에 재표본하는 부트스트랩으로 구한다. 언어별로(Python, Java) 따로 계산한다.

### 7.6 통계

- **1차 검정과 신뢰구간**: **프로젝트 단위 클러스터 부트스트랩** 95% CI(B ≥ 2,000, 시드 고정). 같은 프로젝트의 CVE와 PR은 독립이 아니다. 정책 간 비교(같은 CVE 집합)는 **쌍체 클러스터 부트스트랩**(같은 재표본에서 두 정책의 차이를 계산)을 1차로 쓴다.
- **보조 검정**: CVE 단위 탐지 여부에 McNemar 정확 검정. 프로젝트 군집을 무시하므로 보조로만 보고한다.
- **다중 비교 family(사전 등록)**: 가설 판정 규칙이 CI 기반이므로, family 안 비교 수 m에 대해 **Bonferroni 보정 동시 CI(1 − 0.05/m)**로 판정한다(Holm의 단계 축소는 구간 판정에 바로 적용되지 않아 보수적인 Bonferroni를 쓴다).

| family | 포함 비교 | m(예상) |
|---|---|---|
| F-H1 | 언어별 ρ(Python, Java) | 2 |
| F-H2 | 도구별 Persistence Ratio(semgrep-rules, codeql:security-extended, bandit, grep-baseline) | 4 |
| F-H3 | 도구별 all → ≥high 전환(semgrep, codeql, bandit) | 3 |
| F-H4 | 엔진 쌍(semgrep-rules ∪ codeql:security-extended) × 언어(Python, JS/TS) | 2 |

  family 밖의 비교는 모두 탐색적 분석으로 표시하고 보정하지 않은 CI를 싣는다.
- 효과 크기를 p값보다 먼저 보고한다(재현율 차이와 CI).
- **판정 일치도**: Cohen's κ(2인)와 함께 클래스 유병률, PABAK, Gwet's AC1을 보고한다. 판정자가 3명 이상이면 Fleiss' κ 또는 Krippendorff's α를 쓴다.
- **사람 검증 표본 크기**: G1 언어별 200건(±6.9%p, §6.1-4), G3 층당 ≥ 96건(±10%p, §6.3-2). 근거는 p = 0.5에서 정규 근사 95% CI 반폭이다.

## 8. 실험 설계와 기준선

### 8.1 실험 단위와 절차

```
E1 (RQ1/RQ2b)  CVE c마다: checkout V⁻ → 정책 π 실행 → checkout V⁺ → π 실행 → 매칭 → 줄 대응(map_c) 잔존 판정
E2 (RQ2a)      OWASP Benchmark(Java, Python) 고정 SHA에서 π 실행 → 정답 CSV로 채점
E3 (RQ2c/RQ3)  마찰 표본 저장소의 PR r마다: base, head에서 π 실행 → 줄 대응(map_r) 신규 경고 → 차단 판정
E3t (RQ3 시간) 시간 측정 하위 표본에서 정책별 실제 구성으로 따로 실행 → CI Overhead
E4 (RQ4)       E1~E3 결과를 정책 공간 전체로 결합(경고 집합은 재실행 없이 사후 필터로 계산)
E5 (RQ3 관찰)  마찰 표본 HEAD에서 억제 주석 채굴
E0 (v0.0)      규모 산정 파일럿(§13 v0.0)
```

- **경고 집합 계산의 효율화**: 정책 공간의 대부분(심각도 임계값, 신뢰도 필터, 규칙 부분 집합)은 "가장 넓은 설정으로 한 번 실행 → 사후 필터"로 **경고 집합만** 계산한다. 이렇게 하면 도구 실행 횟수가 (도구 × 버전 × 스냅샷) 수로 제한된다. CodeQL은 `security-and-quality`를 한 번 실행하고 스위트별 쿼리 ID 목록으로 거르는 방식이 각 스위트를 따로 실행한 결과와 같은지 v0.1에서 표본 50개 스냅샷으로 검증한다 ⚠️. 다르면 스위트별로 따로 실행한다.
- **시간 측정은 사후 필터로 하지 않는다(E3t)**: 사후 필터로 만든 정책의 실행 시간은 가장 넓은 설정의 시간이므로 좁은 정책의 실제 비용을 대표하지 못한다. 그래서 CI Overhead는 언어별 PR 50개 정도의 시간 측정 하위 표본에서 **정책별 실제 구성**으로 따로 실행해 잰다.
  - Semgrep: 정책의 규칙 부분 집합만 `--config`로 넘기고, diff 정책은 `--baseline-commit <base>`로 실행한다 ✅(옵션 존재).
  - CodeQL: 스위트별로 `database analyze`를 따로 실행한다. DB 생성 시간은 스위트와 무관하므로 한 번 재고 각 정책에 더한다. `codeql-action`에는 PR에서만 켜지는 **diff-informed analysis**가 있다 ✅(`src/diff-informed-analysis-utils.ts`, 기능 플래그 `DiffInformedQueries`, PR이 아니면 끔, PR diff 범위를 `pr-diff-range` JSON으로 넘김). 이것을 Action 밖에서 같은 방식으로 재현하는 공식 CLI 절차는 찾지 못했다 ⚠️. 그래서 diff 정책의 CodeQL 시간은 full과 같게 두는 **보수적 상한**으로 보고하고, 재현 절차가 확인되면 따로 잰다.
  - 측정은 참조 하드웨어(§10.2)에서 캐시를 비운 상태(cold)와 데운 상태(warm)로 각각 3회 하고 중앙값을 쓴다.
- **diff 범위 정책의 경고 집합**: 전체 스캔 결과에서 base→head 변경 줄(map_r로 대응되지 않는 head 줄)에 걸치는 경고만 남겨 근사한다. Semgrep `--baseline-commit` 실행 결과와 같은지 E3t 표본으로 확인하고 차이를 보고한다.
- **CodeQL 추출 모드**: v0.3 Java부터 `build-mode none`(Java 지원 ✅)과 `autobuild`의 추출 결과가 다를 수 있다. 그래서 추출 모드를 민감도 축으로 두고, Java 하위 표본에서 두 모드의 경고 집합과 Recall 차이를 보고한다. Python과 JS/TS는 `none`만 쓴다.
- **실패 처리**: 도구 실행 실패(파싱 실패, 타임아웃, CodeQL 추출 실패)는 "경고 없음"으로 바꾸지 않는다. 실패로 따로 기록하고, 지표는 (a) 실패를 미탐으로 본 값과 (b) 실패를 제외한 값을 모두 보고한다. 타임아웃 기본값은 스냅샷당 30분이다.
- **Pro 전용 규칙**: semgrep-rules에는 Semgrep CE에서 동작하지 않거나 축소 동작하는 규칙이 섞여 있을 수 있다(비율은 측정 항목 ⚠️, 첫 실측은 v0.0 파일럿). 실행 로그의 경고·오류 메시지로 그런 규칙을 식별해 목록과 비율을 보고하고, 정책 정의에서 "CE에서 실행된 규칙"만 집계한다.

### 8.2 정책 공간 Π (v0.1 초안)

| 축 | 값 |
|---|---|
| 도구/규칙 세트 | `semgrep:all@<sha>`(고정 SHA의 언어 디렉터리 전체. §4.5-2에 따라 현행 또는 2024-12 스냅샷), `codeql:default`, `codeql:security-extended`, `codeql:security-and-quality`, `bandit:all`, `grep-baseline`, (v0.2) `opengrep-engine:all@0f5a85ce`. 공식 레지스트리 팩(`p/default` 등)은 서버에서 받아야 해 재현성이 낮으므로 쓰지 않는다. 기본 팩을 흉내 내야 하면 특정 날짜의 팩 규칙 ID 목록을 받아 고정한다(v0.4 선택) |
| 심각도 임계값 | 공통 4등급 **low / medium / high / critical** 기준 all / ≥ medium / ≥ high / ≥ critical. 대응표는 아래(구현은 `src/ci_policy_bench/sarif.py`에 있다. 별도 `specs/severity-map.yaml` 파일은 두지 않았다) |
| 신뢰도 필터 | 없음 / 규칙 메타데이터의 confidence ≥ medium(지원하는 도구만) |
| 스캔 범위 | full / diff |
| 조합 | 단일 / 두 도구 합집합 / 전체 합집합 |
| 추출 모드(Java만, 민감도) | CodeQL `none` / `autobuild` |

**심각도 대응표(공통 4등급)**

| 도구 | 원본 필드와 값 | 공통 등급 | 확인 |
|---|---|---|---|
| Semgrep 규칙 | `severity`: `CRITICAL` / `HIGH` / `MEDIUM` / `LOW`. 레거시 `ERROR` → HIGH, `WARNING` → MEDIUM, `INFO` → LOW | critical / high / medium / low | ✅(rule syntax 문서). 주의: CLI `--severity` 옵션 문서는 아직 `INFO, WARNING, ERROR`만 적는다 ✅. 또 Semgrep의 SARIF 출력은 `defaultConfiguration.level`에 **CRITICAL과 HIGH를 둘 다 `error`로** 쓰고(MEDIUM·WARNING → `warning`, LOW·INFO → `note`) ✅(`src/osemgrep/reporting/Sarif_output.ml`, SHA `c4dbe9ee`), 규칙 속성에는 `security-severity`가 규칙 메타데이터에 있을 때만 들어간다 ✅. 그래서 SARIF만으로는 critical과 high를 나눌 수 없다. 공통 등급은 **고정 SHA의 규칙 YAML에서 규칙 ID로 `severity`를 찾아** 정하고, YAML을 찾지 못한 규칙만 SARIF level로 대신한다(error → high) |
| CodeQL(보안 쿼리) | `security-severity` 점수: > 9.0 critical, 7.0–8.9 high, 4.0–6.9 medium, 0.1–3.9 low. 0.0이나 범위 밖은 보안 심각도 없음 | 그대로 | ✅(GitHub SARIF 문서) |
| CodeQL(품질 쿼리, `security-severity` 없음) | 쿼리 메타데이터 `@problem.severity`(`error` / `warning` / `recommendation`) ✅(`docs/codeql/writing-codeql-queries/metadata-for-codeql-queries.rst`). SARIF 규칙 `properties`에 어떤 키로 실리는지는 첫 실제 SARIF로 확인 ⚠️ | **보안 정책에서는 제외**한다(기본). 민감도 분석에서만 error → medium, warning → low로 넣는다 | ✅ / SARIF 키 ⚠️ |
| Bandit | SARIF **result** `properties.issue_severity`와 `properties.issue_confidence`: HIGH / MEDIUM / LOW. `level`은 HIGH → error, MEDIUM → warning, LOW → note | high / medium / low(critical 없음). 신뢰도는 `issue_confidence` | ✅(`bandit/formatters/sarif.py`, SHA `2d5467c4`) |
| gosec | SARIF **rule** `properties.tags = ["security", <SEVERITY>]`(HIGH / MEDIUM / LOW), `properties.precision` = 신뢰도 소문자, `defaultConfiguration.level`은 심각도에서 계산 | high / medium / low. 신뢰도는 `precision` | ✅(`report/sarif/formatter.go`, SHA `244f1f6f`) |
| grep-baseline | 패턴별로 사전 지정 | — | 본 프로젝트 저작물 |

### 8.3 기준선 (Baselines)

| ID | 기준선 | 목적 |
|---|---|---|
| **B0 무정책** | 경고 0. Recall 0, 마찰 0 | 원점 |
| **B1 치환 기준선(우연 수준)** | 정책 π의 실제 경고를 **같은 파일 안의 무작위 줄**로 옮긴다. 파일별 경고 수, 규칙, CWE는 유지한다. 이렇게 옮긴 경고로 Recall_loc(line, func 기준)을 계산하고 200회 반복해 기대값과 분포를 얻는다. file 기준은 파일 내 치환에 불변이므로, **저장소 안의 대상 언어 파일 사이**에서 크기(LOC) 비례로 옮기는 변형을 쓴다. 마찰 쪽은 각 PR을 확률 BR_π로 무작위 차단하는 기준을 둔다 | 경고 밀도가 높은 도구가 우연히 L과 겹치는 효과를 분리한다. 모든 Recall을 B1과 함께 보고한다(Excess_loc, §7.1). Youden 0 기준과 같은 역할 |
| **B2 단순 싱크 grep** | 언어별 위험 API 이름 목록(예: `eval`, `exec`, `subprocess` + `shell=True`, `pickle.loads`, `innerHTML`)을 정규식으로 찾는 수십 줄짜리 규칙. 목록은 공개 문서와 일반 지식으로 작성해 **test 실행 전에** 고정한다 | 정교한 엔진이 단순 패턴보다 얼마나 나은가 |
| **B3 언어 기본 린터** | Bandit(Python), gosec(Go) 기본 설정 | 업계에서 흔한 최소 구성 |
| **B4 전체 규칙(semgrep) / 기본 스위트(CodeQL)** | `semgrep:all@<sha>`(언어별 전체 규칙. 이름을 "도구 기본값"에서 바꿨다. Semgrep 사용자의 실제 기본값인 레지스트리 팩이나 `--config auto`와 다르기 때문이다), CodeQL `default` 스위트 | 넓게 켜는 팀(semgrep)과 기본값을 쓰는 팀(CodeQL)의 기준 |
| **B5 강화 설정** | CodeQL `security-extended`, 전체 합집합 | 상한(탐지 최대, 마찰 최대) 기준 |

### 8.4 같은 경고 판정: 줄 대응 우선, 지문은 민감도

V⁻와 V⁺, base와 head 사이에서 "같은 경고"를 판정하는 방법이 Recall_fix와 마찰 지표를 좌우한다.

- **1차(유일한 판정 기준)**: diff hunk 기반 줄 대응 map(§6.1-3) + 같은 도구 + 같은 규칙 ID (+ 잔존 판정에서는 같은 CWE 유형). 줄 텍스트가 바뀌어도 대응 위치에서 같은 규칙이 울리면 같은 경고다. 이 정의를 §7.1(잔존, Recall_fix)과 §7.3(신규 경고)에 똑같이 쓴다.
- **민감도 분석**: (a) SARIF `partialFingerprints`(CodeQL `primaryLocationLineHash` ✅). 계산 방식 ✅(`codeql-action` `src/fingerprints.ts`, SHA `776237d4`): 경고 줄에서 시작해 공백·탭을 뺀 **처음 100자**에 대한 롤링 해시(곱수 37)이고, 같은 해시가 파일 안에 여러 번 나오면 `<hash>:<n>`으로 순번을 붙인다. 줄 끝 문자는 `\n`으로 정규화한다. 따라서 수정이 경고 줄이나 바로 아래 줄을 바꾸면 지문이 바뀐다. R-01에서 지적한 "같은 규칙이 계속 울려도 사라짐으로 집계" 문제가 코드로 확인된 셈이다. (b) 자체 지문 = hash(도구, 규칙 ID, 파일 경로(이름 변경 추적 후), 경고 위치 줄의 공백 정규화 텍스트, 둘러싼 함수 이름). 두 방식으로 지표를 다시 계산해 1차 정의와의 차이를 보고한다. 차이는 주로 "수정이 경고 줄을 바꾼" 사례(골든 테스트 G-2)에서 생길 것으로 예상한다.
- **정확도 측정(v0.2)**: 같은 표본에서 사람이 "같은 경고인가"를 판정해 줄 대응 방식과 지문 방식의 정확도를 각각 측정한다.

### 8.5 사용자 저장소 정책 추천: `cpb advise` (v0.3)

벤치마크(E1~E3)는 "어떤 정책이 일반적으로 어떤가"를 잰다. 사용자는 "내 저장소에는 무엇을 켤까"를 묻는다. `cpb advise`는 E3의 PR 재생을 사용자 저장소 하나에 적용하고, 탐지력은 이 프로젝트의 벤치마크 수치를 빌려 와서 둘을 한 표로 보여 준다.

**입력**: 로컬 clone(읽기 전용), PR 개수(`--prs`, 기본 20) 또는 기간(`--since`/`--until`), 사용자 한도(`--max-block-rate` 기본 0.10, `--max-ci-seconds`, `--bound point|upper`, `--prefer detection|friction|speed`). 얕은 clone은 PR 이력이 잘리므로 거부한다.

**PR 정의**: E3와 같다(§6.3-1). 착지 지점 = first-parent 이력의 머지 커밋(base = 첫 부모), 또는 squash/rebase 저장소면 모든 first-parent 커밋이다. `auto`는 최근 first-parent 커밋(max(2N, 50)개) 중 머지가 절반 이상이면 머지 커밋을 쓴다. 오래전에만 머지 커밋을 쓴 저장소에서 몇 년 전 PR을 재생하지 않기 위해서다.

**측정(사용자 저장소에서)**

| 항목 | 정의 |
|---|---|
| 차단 PR 비율 | 정책이 신규 경고(§8.4의 줄 대응 기준)를 하나 이상 내는 PR의 비율. 저장소 하나라서 군집이 없으므로 Clopper-Pearson 95% 구간 |
| PR당 신규 경고 | 평균, p95, 최대. 차단을 일으킨 규칙 상위 5개 |
| head의 기존 경고 | 최신 head를 전체 스캔했을 때 정책이 내는 경고 수. 기준선(baseline) 없이 전체 스캔 차단을 켜면 첫날부터 마주할 양 |
| 스캔 시간 | 최신 head 전체 스캔 시간(전체 스캔 CI 작업의 시간), PR당 base+head 스캔 시간 |
| 억제 주석 | head의 `nosemgrep`, `# nosec`(Python), `#nosec`(Go), `codeql[...]`/`lgtm[...]` 수 |

**스캔 범위**: Semgrep CE·Opengrep(`--enable-interfile` 없이)·Bandit의 규칙은 파일 하나만 본다. 그래서 PR이 바꾼 파일만 base와 head에서 스캔해도 신규 경고는 전체 스캔과 같다. 대상 저장소의 `.semgrepignore`도 함께 둔다. CodeQL과 gosec은 파일 사이 분석이라 전체 트리를 스캔하고, 커밋별로 캐시한다. `--scope full`은 모든 스캐너가 전체 트리를 스캔하며, 동등성 확인용이다. 확인 결과는 docs/advise-validation.md에 적는다.

**탐지력(벤치마크에서 빌려 옴)**: 패키지에 든 `resources/benchmark-summary.json`(`cpb bench-summary`로 v0.3 결과에서 생성)의 정책별 E1 Recall_loc을 쓴다. 언어별 값(JS와 TS는 묶음)을 저장소 언어의 바이트 비율로 가중 평균하고, E2 Score도 함께 보여 준다. **사용자 코드에서 잰 값이 아니며**, 고정 버전 도구와 2024-12 규칙 스냅샷에 대한 값이다. 설치된 도구 버전이 다르면 보고서가 그렇게 표시한다.

**선택 규칙**

1. 차단 후보는 다음을 모두 만족하는 정책이다.
   - 도구가 실패하지 않았다.
   - 차단 비율(또는 `--bound upper`면 95% 상한)이 한도 이하다.
   - (지정했다면) 전체 스캔 시간이 한도 이하다.
2. `prefer=detection`이면 후보 중 다음 순서로 고른다. friction·speed는 각각 차단 비율, 스캔 시간을 먼저 본다.
   1. 가중 Recall_loc이 가장 높은 것
   2. 그다음 E2 Score가 높은 것
   3. 그다음 차단 비율이 낮은 것
   4. 그다음 시간이 짧은 것
3. 한도를 무시하면 탐지력이 더 높은 정책이 있을 수 있다. 그런 정책은 **보고 전용**(주석/SARIF 업로드, 빌드 실패 없음)으로 함께 추천한다. 탐지력은 (가중 Recall_loc, E2 Score) 순서로 비교한다. E1 값이 없으면 E2 Score가 정한다.
4. 후보가 없으면 종료 코드 3을 내고 보고서는 쓴다.

**출력**: `advise.html`(스크립트·외부 자원 없는 단일 파일), `advise.md`, `advise.json`(`--rescore`로 스캔 없이 다시 고를 수 있는 원자료), `new-alerts.sarif`, `configs/`. `configs/`의 GitHub Actions 예시는 다음과 같다.
- Semgrep/Opengrep: `--baseline-commit`으로 PR이 새로 만든 경고에서만 실패한다. Semgrep의 같은 경고 판정은 자체 지문이라 §8.4와 조금 다를 수 있다.
- Bandit: base의 같은 파일을 `-b` 기준선으로 쓴다.
- gosec: 기준선이 없어 전체를 보고한다.
- CodeQL: 저장소 규칙 세트의 "Require code scanning results" 임계로 차단한다.

**종료 코드**: 0 추천함, 2 입력 오류, 3 한도를 만족하는 정책 없음, 4 일부 PR에서 스캐너 실패(부분 결과), 1 예기치 않은 오류.

**한계**
- PR 수가 작으면 차단 비율 구간이 넓다. 20개에서 0건 차단이면 95% 상한이 약 17%다.
- 오탐 여부는 판정하지 않는다. 차단이 정당했는지(FBR)는 §6.3의 사람 판정 도구로 따로 해야 한다.
- 벤치마크 재현율은 PyPI·npm CVE에서 왔다. Java·Go 저장소에는 E1 값이 없고, E2(Java)만 있다.
- **v0.3.0이 싣는 요약에는 E1이 없다.** E1 전체 실행(299건)을 133건에서 중지했고(README "E1"), 부분 실행은 집계하지 않았다. 그래서 v0.3.0의 advise는 E2 Score(Python·Java, 합성 테스트 케이스)로 순위를 정하고, JavaScript·Go 저장소에는 벤치마크 값이 없어 차단 비율·스캔 시간으로 정한다.

## 9. 아키텍처와 디렉터리 구조

### 9.1 파이프라인

```
 datasets ──▶ select (필터, 분할, 시드) ──▶ targets.jsonl (repo, sha 쌍, L)
                                                │
 policies.yaml ──▶ plan (도구 × 스냅샷 실행 목록, 캐시 확인)
                                                │
                ┌───────────────────────────────┘
                ▼
         runner (컨테이너, 네트워크 차단, 타임아웃)
           ├─ checkout (git, 고정 SHA)
           ├─ tool adapters: semgrep | opengrep | codeql | bandit | gosec | grep-baseline
           └─▶ SARIF (원본, 로컬) ──▶ normalize ──▶ alerts.jsonl (코드 조각 제거, v0.1은 Parquet 대신 JSONL)
                                                        │
                                       ┌────────────────┼──────────────────┐
                                       ▼                ▼                  ▼
                                 match (G1, §6.4)   score-synthetic (G2)  pr-replay (G3)
                                       └────────────────┼──────────────────┘
                                                        ▼
                                     policy-eval (사후 필터로 Π 전체 계산, §8.1)
                                                        ▼
                                stats (클러스터 부트스트랩, McNemar, Pareto)
                                                        ▼
                                  report (JSON + Markdown/HTML, run_id 추적)

 triage UI(로컬 정적 페이지 또는 CLI) ──▶ labels/*.jsonl (G3 판정)
```

### 9.2 핵심 인터페이스 (개념)

```
ToolAdapter.version() -> ToolVersion          # 엔진 버전 + 규칙/쿼리 팩 버전/SHA
ToolAdapter.run(snapshot: Path, cfg) -> RunResult
RunResult = { sarif_path, status: ok|fail|timeout, wall_ms, peak_rss_mb, stderr_tail }

Policy = { id, tools: [ToolRef], severity_min, confidence_min, scope: full|diff, combine: union }
Policy.filter(alerts: Table, ctx) -> Table     # 재실행 없이 사후 필터
```

- 새 도구(또는 v1.0 이후 LLM 탐지기)는 `ToolAdapter`만 구현하면 같은 지표로 평가된다. 출력은 반드시 SARIF 2.1.0이어야 한다.

### 9.3 디렉터리 구조

**v0.1에 실제로 있는 구조**:

```
ci-policy-bench/
├── DESIGN.md  README.md  LICENSE  NOTICE  CONTRIBUTING.md
├── pyproject.toml  uv.lock  .python-version  .env_template  .gitignore
├── .github/workflows/ci.yml      # 비밀값 없는 job만: 잠금 설치, 테스트, 샘플 실행, 결정론 비교
├── src/ci_policy_bench/
│   ├── cli.py                    # cpb select|run|score|report|ingest|fetch|fixtures
│   ├── pipeline.py  config.py    # 단계 실행, 실행 매니페스트, 내용 주소 run_id
│   ├── targets.py                # ingest(CVEfixes 허용 컬럼), 필터, 분할, 홀드아웃 봉인
│   ├── diffmap.py                # diff hunk 줄 대응 map_c
│   ├── functions.py              # 함수 경계(Python ast)
│   ├── snapshot.py               # 커밋 색인, 체크아웃(git archive)
│   ├── matching.py               # L_c, loc/loc⁺, 잔존 판정
│   ├── cwe.py  sarif.py  policy.py  provenance.py  fixtures.py  fetch.py  report.py
│   ├── tools/                    # grep(B2), recorded(SARIF 재생), semgrep, codeql, bandit
│   └── scoring/                  # recall.py, baseline.py(B1), stats.py(부트스트랩, McNemar)
├── specs/                        # cwe/, spdx/, grep-baseline/, datasets/, tools.lock.yaml
├── experiments/v0.1-recall.yaml  # 실제 데이터용(오프라인 실행 불가)
├── examples/sample/              # 합성 저장소 레시피, 합성 데이터셋, 합성 도구 2개의 기록 SARIF
└── tests/                        # 단위 테스트 + 골든 테스트 G-1~G-8 + 샘플 종단 테스트
```

**목표 구조(계획, v1.0까지)**:

```
ci-policy-bench/
├── DESIGN.md  README.md  LICENSE  NOTICE  CONTRIBUTING.md  CITATION.cff  SECURITY.md
├── pyproject.toml  uv.lock
├── docker/
│   ├── Dockerfile.base        # 베이스 이미지 digest 고정, Python, git
│   ├── Dockerfile.semgrep     # 엔진 버전 고정
│   └── (CodeQL은 `cpb fetch codeql --accept-codeql-terms`로 사용자가 직접 내려받음, 이미지에 미포함. v0.2는 스크립트 대신 CLI 명령)
├── src/ci_policy_bench/
│   ├── cli.py                 # cpb select|plan|run|match|score|replay|triage|report
│   ├── datasets/              # cvefixes, morefixes, projectkb, ghsa, owasp_benchmark
│   ├── ingest/                # 허용 컬럼 변환(코드 본문·작성자 정보 제거), 시간 홀드아웃 봉인
│   ├── targets/               # 필터(OSI·미러·V⁻ 라이선스), 분할, 수정 위치(L), 줄 대응 map, 함수 경계
│   ├── tools/                 # 어댑터: semgrep, opengrep, codeql, bandit, gosec, grep_baseline
│   ├── sarif/                 # 파서, 정규화, 코드 조각 제거, 지문
│   ├── policy/                # 정책 정의, 심각도 대응표, 사후 필터
│   ├── matching/              # loc/loc⁺/cwe 매칭, CWE 계층, 잔존 판정, 치환 기준선
│   ├── provenance/            # 규칙 생성일(born), 픽스처 누수 검사
│   ├── replay/                # PR 재생, 신규 경고 계산
│   ├── scoring/               # recall.py, synthetic.py, friction.py, pareto.py, stats.py
│   ├── triage/                # 경고 풀, 층화 표본, 맹검 판정 도구, 다중 대치, IAA(κ, PABAK, AC1)
│   └── report/
├── specs/
│   ├── tools.lock.yaml        # 도구 버전, 규칙 저장소 SHA, 쿼리 팩 버전, 이미지 digest
│   ├── datasets/*.yaml        # 출처, 버전/DOI, sha256, 라이선스 메모
│   ├── cwe/                   # 고정 CWE 버전(4.21), SAST 적용 가능 CWE 목록, 호환 대응표
│   ├── spdx/                  # 고정 SPDX License List 버전 + OSI 허용 목록
│   ├── prereg/                # 사전 등록 사본(가설, 판정 규칙, family, 표본 크기) + 등록 URL
│   ├── holdout/               # 시간 홀드아웃 CVE ID 솔트 해시 목록(봉인)
│   ├── severity-map.yaml      # 도구별 심각도 → 공통 4등급 (v0.1은 sarif.py에 내장)
│   ├── policies/*.yaml        # 정책 공간 Π
│   ├── grep-baseline/*.yaml   # B2 패턴(본 프로젝트 저작물, MIT)
│   └── splits/{dev,test}.txt  # CVE/프로젝트 식별자
├── data-cards/                # 파생 정답 데이터 설명(CC BY 4.0 출처 표시)
├── experiments/*.yaml         # 실행 구성(대상, 정책, 시드, 타임아웃)
├── docs/                      # triage-guide.md, metrics.md, threats.md
├── third_party/LICENSES/      # CC BY 4.0, Semgrep Rules License, CodeQL Terms(링크), GPL 등
├── tests/                     # 단위 테스트 + 작은 합성 저장소 골든 테스트
├── labels/                    # 사람 판정 결과(G1 검증, G3 경고 판정). 판정자 ID는 가명, 코드 조각 없음
├── releases/                  # 공개 승격된 결과(코드 조각 제거·embargo 확인 후)
├── work/        (gitignore)   # 체크아웃, 원본 SARIF, CodeQL DB
├── cache/       (gitignore)   # (도구 버전, 스냅샷 SHA) 키 실행 캐시
└── results/     (gitignore; 공개 결과는 releases/로 승격, 코드 조각 제거 확인 후)
```

### 9.4 v0.1 구현 현황 (2026-11-29, 구현 검토 반영)

구현과 설계가 다른 곳은 **설계와 다름**으로 표시한다. 테스트는 로컬 fixture만 쓴다(`uv run pytest`). 외부 도구는 테스트에서 가짜 스크립트로 대신한다.

| 설계 항목 | 상태 | 비고 |
|---|---|---|
| 줄 대응 map_c(§6.1-3), L_c, loc/loc⁺, 잔존 판정(§7.1) | 구현 | `git diff -M --unified=0`. hunk 본문의 `-- `·`++ `로 시작하는 줄을 파일 머리로 오인하던 문제를 고쳤다(M-01). 골든 테스트 G-1~G-8 통과 |
| Recall_loc / Recall_fix / RAR / Pers, 항등식 | 구현 | 항등식을 샘플 종단 테스트로 검사 |
| Recall_fix^pre(규칙 생성일) | 부분 | Semgrep형 규칙 저장소(규칙 YAML의 첫 추가 커밋, `--follow`)와 수기 날짜 파일. 미상은 "측정 불가"와 하한·상한으로 보고(M-07). CodeQL `.ql` 생성일 계산과 "100건 사람 확인"은 미구현 |
| 픽스처 누수 표시 | 부분 | Semgrep형 테스트 파일(같은 이름, 다른 확장자)만. CodeQL `ql/test` 검사는 미구현 |
| 치환 기준선 B1 | 구현 | line·func는 파일 내, file은 파일 간(줄 수 비례). 실제 Recall과 같은 ±k를 쓴다(m-05). 마찰 쪽 B1은 v0.3 |
| 클러스터 부트스트랩, Bonferroni, McNemar(보조), Clopper-Pearson(점검용) | 구현 | 같은 재표본을 모든 정책에 써서 쌍체 비교 |
| H2, H4(탐지) 판정 | 부분 | 판정 전 조건(§2.2, M-09) 구현. H4는 두 정책이 모두 정상 실행된 CVE만 쓴다(m-06). **설계와 다름**: H4는 언어별(F-H4, m=2)이 아니라 test 전체로 계산 |
| 9개 민감도 조합, 프로젝트 가중 재현율, 언어별 분해 | 구현 | CWE별 분해는 미구현. 여러 언어를 고친 CVE는 언어 집합을 저장하고 어느 한 언어라도 지원하는 도구를 실행한다(m-08). 언어별 분해는 변경 파일이 가장 많은 언어 기준 |
| 실패 처리(미탐 처리 / 제외) | 구현 | 상태 `ok`·`fail`·`timeout`·`na`(언어 미지원). 합집합 정책은 모든 구성 도구가 실패할 때만 실패이고, 일부 실패는 `partial`로 센다(m-06) |
| SARIF 정규화 | 구현 | semgrep(규칙 YAML 심각도), codeql(security-severity), bandit, gosec, generic. `tool.extensions`의 규칙도 찾는다(m-10, 실제 CodeQL 출력으로는 미확인). 상대 URI도 퍼센트 디코딩한다(m-02). **설계와 다름**: SARIF JSON 스키마 검증은 하지 않고 구조만 확인한다. 소스 억제(`suppressions`)가 있는 결과는 버린다 |
| 함수 경계 | 부분 | **설계와 다름**: tree-sitter 대신 Python 표준 `ast`. JS/TS는 함수 경계가 없어 func 기준이 line 기준으로 대체되고, 보고서에 `func_fallback` 수로 나온다. 줄 번호는 `\n`으로만 나눈다(m-01) |
| ingest(허용 컬럼), 이메일 검사 | 구현 | 합성 SQLite로 검사. 실제 CVEfixes 덤프로는 아직 실행하지 않았다 |
| 필터(§6.1-2), 프로젝트 단위 분할 | 부분 | 저장소 메타데이터(SPDX, 미러 여부)는 **수기 파일**이다(GitHub 수집 미구현). GitHub식 옛 SPDX ID(`GPL-2.0` 등)를 현행 ID로 바꾸고, 허용 목록 20개 전부에 V⁻ 라이선스 문구 서명을 두었다(SPDX 3.29.0 원문 15종으로 확인, M-08). 서명이 없는 허용 라이선스는 `license_signature_missing`으로 따로 집계한다. 공개일 없는 항목은 `no_published_date`(m-07) |
| 시간 홀드아웃 봉인 | 부분 | 메커니즘만 구현. 봉인 대상 소스(MoreFixes·GHSA)는 미구현이라 CVEfixes만 쓰면 0건(§6.1-6, m-12). 봉인 해시는 작업 디렉터리에 쓰고 `specs/holdout/`으로 자동 복사하지 않는다 |
| 도구 스냅샷 | 구현 | `git archive` 대신 트리의 blob을 직접 쓴다. 대상 저장소의 `.gitattributes`(`export-ignore`, `export-subst`)가 도구 입력을 바꾸지 못한다. 심볼릭 링크와 하위 모듈은 건너뛴다(M-02) |
| 도구 어댑터 | 부분 | grep(B2, 실제 실행), recorded(SARIF 재생), semgrep, codeql, bandit. 실행 전에 이전 SARIF와 CodeQL DB를 지운다(M-03). Semgrep은 언어 디렉터리별 `--config`, `--metrics off`, `--disable-version-check`, `--no-rewrite-rule-ids`로 실행한다(M-11, m-09, M-06). **semgrep 어댑터는 가짜 스크립트로, codeql·bandit은 명령 구성만 테스트했다. 실제 도구로는 실행 검증하지 않았다.** "CE에서 실행된 규칙만 집계"(§8.1)는 미구현. Opengrep·gosec 어댑터는 v0.2·v0.4 |
| 버전·규칙 고정(§10.2) | 부분 | 도구 버전은 **실행 전**에 정확 비교한다(부분 문자열 아님). 불일치하면 아무것도 쓰지 않고 멈춘다(M-04). Semgrep 규칙 checkout은 `rules_sha`와 HEAD·dirty 여부를 대조한다. CodeQL 스위트는 `pack@version:path`로 쿼리 팩 버전을 반드시 적어야 한다(M-05). `tools.lock.yaml`과 실험 설정의 자동 대조는 아직 없고, 매니페스트에 그 sha256을 기록한다 |
| 컨테이너, 네트워크 차단 실행(§10.3) | v0.2에서 구현 | §9.5 |
| 실행 캐시, 도구 비결정성 3회 측정(§10.4) | 캐시는 v0.2에서 구현, 비결정성 측정은 미구현 | §9.5 |
| 실행 매니페스트, 결정론 | 구현 | `scores.json`·`report.md`는 같은 입력에서 바이트 단위로 같다(테스트와 CI). run_id는 설정, 대상, 코드 버전에 더해 **도구 내용 지문**(패턴·기록 SARIF 해시, 엔진 버전, 규칙 checkout HEAD, 날짜 파일 해시)을 해시한다(M-05). 매니페스트는 마지막에 쓰고, 채점은 매니페스트와 고정 버전을 다시 확인한다(M-04). 선택(select)은 입력 해시가 같을 때만 재사용한다(m-04). 보고서는 run 디렉터리에 복사한 `select.json`을 읽는다(m-03) |
| 표 형식 | 다름 | **설계와 다름**: Parquet/DuckDB 대신 JSON/JSONL. 런타임 의존성은 PyYAML 하나 |
| 데이터셋 내려받기, 저장소 클론 | 구현 | 체크섬(sha256/md5) 확인 후에만 파일을 둔다. 테스트는 `file://`과 로컬 저장소로만 한다 |
| 사전 등록, G1 사람 검증 200건, test 세트 실제 실행 | 미실행 | v0.1 DoD는 아직 충족하지 않았다 |

### 9.5 v0.2 구현 현황 (2026-11-30)

"구현"은 **실제 데이터와 실제 도구로 끝까지 한 번 실행해 결과를 얻은 것**만 뜻한다. 실행 환경: macOS arm64(12코어 호스트), Rancher Desktop의 moby VM(6 CPU, 12 GB, 다른 작업과 공유). E2는 `--network none` 컨테이너, E1·E3은 같은 고정 버전을 호스트에서 실행했다(`CPB_NO_CONTAINER=1`, 네트워크 격리 없음, 아래 표). 결과 수치는 README "v0.2 첫 실제 결과"에 있다.

| 항목 | 상태 | 비고 |
|---|---|---|
| 실제 CVE 수정 커밋 데이터 | 구현(표본) | **설계와 다름**: 1차 소스를 CVEfixes에서 **GitHub Advisory Database**(CC BY 4.0, 커밋 `322bd466` 고정)로 바꿨다. CVEfixes zip(12.7 GB)이 Zenodo에서 약 0.3 MB/s로 내려와 약 12시간이 걸리기 때문이다(2026-11-30 측정). GHSA는 수정 커밋을 `FIX`가 아니라 `WEB` 참조로 적으므로 "권고문이 가리키는 GitHub 커밋이 정확히 하나면 그것이 수정 커밋"이라는 휴리스틱을 쓴다. 이는 §6.5의 레이블 잡음에 해당하고, G1 사람 검증으로 재야 한다(미실행). 2022~2025년 검토된 권고 19,505건 → PyPI·npm, CVE 별칭, 커밋 참조 1개 조건을 통과한 2,530행 → SAST 적용 CWE 839건(v0.2 검토 MN-07 반영 전에는 2,531행·838건, 표본 80건은 같음) → 생태계별 40건 표본(시드 20261130, 프로젝트당 1건) → GitHub API 메타데이터와 V⁻ 필터 후 29건 → 30분 상한을 위해 시드 고정 부분 표본 14건 |
| 저장소 메타데이터 자동 수집(§4.4) | 구현 | `cpb meta repos`(GitHub REST `GET /repos`). **설계와 다름**: "최근 2년 PR·이슈 활동"을 `pushed_at` 2년 이내로 대신하고, README 첫머리 미러 표기 검사는 하지 않는다 |
| 크기 상한(§10.5) | 구현 | **설계와 다름**: v0.2 표본은 GitHub `size` 300 MB(설계 2 GB) 초과 저장소를 뺐다(14건). 실행 시간 때문이다 |
| Semgrep CE 실제 실행 | 구현 | 엔진 1.187.0(공식 이미지, digest 고정) + 규칙 2024-12 스냅샷 `0f5a85ce`(§4.5-2(c), 공개 가능한 규칙 세트). 언어 디렉터리 `--config`는 오류 없이 읽혔다(python 374 규칙). 컨테이너에서는 `SEMGREP_ENABLE_VERSION_CHECK=0`이 없으면 `--version`이 약 2분 멈췄다 |
| CodeQL 실제 실행 | 구현 | 번들 2.27.6(linux-arm64, sha256 확인)을 읽기 전용으로 마운트. Python은 Python 이미지, JS/TS는 **Node.js 이미지**(TypeScript 추출기가 `node`를 요구)에서 실행. `--no-download`로 팩을 번들에서만 읽는다: **번들만으로 오프라인 동작 확인**(m-11 해소). default와 security-extended가 커밋당 DB 하나를 공유한다 |
| 컨테이너·네트워크 차단(§10.3) | 구현 | `--network none --read-only`, 호출자 uid, tmpfs HOME. 이미지는 digest 고정. CodeQL CLI는 이미지에 넣지 않는다 |
| 실행 캐시(§10.4) | 구현 | 키 = 도구 지문 전체(엔진 버전, 이미지 id, 규칙 HEAD, 스위트, 스캔 플래그, CodeQL 배포 파일 목록 해시) + cpb 소스 sha256 + 스냅샷 형식 버전 + 커밋 SHA(구현 검토 v0.2 MJ-03). CodeQL DB 캐시 키도 CLI 버전과 배포 파일 목록 해시를 포함한다. 적중은 timing에 `cached: true`로 남는다(MN-06). 30분 상한에 걸린 실행을 이어 가는 데 썼다 |
| E1 Recall_fix·RAR·Recall_fix^pre | 구현(표본) | CVE 14건(Python 6, JS/TS 8), 스냅샷 28개, 도구 실패 0. **설계와 다름**: 호스트 실행(`CPB_NO_CONTAINER=1`). 공유 컨테이너 VM에서 14건이 30분 상한을 넘었고(약 8건 처리), 이어서 데몬이 약 25분 응답하지 않았다. 첫 호스트 실행은 스냅샷이 이 저장소의 gitignore된 `work/` 아래에 있어 Semgrep이 0개 파일을 스캔했다. 이를 고쳐 스냅샷을 git 작업 트리 밖에 두고 다시 실행했다(§9.5 아래 "발견한 문제"). `report_split: all`(dev 조정 없음). H2·H4는 판정 전 조건으로 결론 없음. 최종 수치는 Semgrep 규칙별 시간 제한을 끈 실행(1,552 s)이고, 새 clone에서 같은 수치를 다시 얻었는지는 §9.5 끝의 검증 기록에 적는다 |
| E2 OWASP Benchmark Python Youden J | 구현 | 1,230 테스트 케이스, 14 범주, 정책 7개. **BenchmarkUtils와의 교차 검증은 하지 않았다**(§6.2 요구, 미실행). BenchmarkUtils 리더별 CWE 재매핑은 옮기지 않았다 |
| Semgrep 스캔 범위 | 설계와 다름(명시) | Semgrep은 자체 무시 규칙(기본값 `node_modules/`, `dist/`, `build/`, `vendor/`, `*.min.js`, `test/` 등, 대상 저장소의 `.semgrepignore`가 있으면 그것)을 적용한다. 정답 색인(§6.1)의 파일 중 일부를 도구가 보지 않을 수 있다. 실제 CI에서도 같은 동작이므로 v0.2는 그대로 두고 여기 적는다. 이번 E1 표본의 수정 위치 14건 중 해당 경로는 0건이었다(v0.2 검토 MN-05). 도구별 스캔 파일 목록 기록은 미구현 |
| E2 CodeQL sqli 범주 | 미확인 ⚠️ | CodeQL이 sqli 16건에 `py/sql-injection` 결과를 내지 않았다. 쿼리 범위(BenchmarkPython DB 드라이버 모델링)인지 어댑터 문제인지 확인하지 않았다 |
| E3 PR 재생 마찰 | 구현(파일럿) | 저장소 4개, PR 20개(스냅샷 40개), 도구 실패 0. 호스트 실행. 첫 실행에서 대상 언어가 없는 스냅샷에도 CodeQL을 돌려 15개 PR이 실패로 빠졌고, 캐시 적중 시 절대 경로가 어긋나 모든 head 경고가 신규로 세어졌다. 둘 다 고친 뒤 다시 실행했다(§9.5 아래 표). Semgrep 규칙별 시간 제한을 끈 최종 실행에서 7개 정책 모두 신규 경고 0(대상 언어 파일을 바꾼 PR 6개, base·head 경고 수 모두 같음). 시간 제한이 있던 실행의 `semgrep:all` 신규 경고(PR당 5.9~9.2)는 비결정성 잡음이었다. FBR·FB/100·Block Precision은 판정 레이블이 없어 **계산하지 않았다**. CI Overhead는 가장 넓은 구성의 시간(상한)이며 E3t(정책별 실제 구성 측정)는 미실행. 억제 주석 밀도(E5)는 재생 저장소 4개의 고정 head에서 집계 |
| 맹검 판정 도구(§6.3) | 도구만(판정 0건) | `cpb triage sample/import/agree`, `docs/triage-guide.md`. 양식은 시작 줄과 고정 약점 문구(`specs/cwe/triage-categories.yaml`)만 보여 준다. 도구별 CWE 태그 목록과 경고 길이는 도구를 드러내므로 숨긴다(v0.2 검토 MJ-01). 레이블이 생기면 FBR은 다중 대치(M=50) × 프로젝트 클러스터 부트스트랩을 Rubin 규칙으로 합친 구간, FB/100 구간, NB 변형(FBR^NB, P̂^NB), (PR, 규칙) 묶음 대치 변형, FBR 퇴화 판정(§7.3), 2인 판정 비율과 "예비" 여부를 계산한다(MJ-02). **판정은 0건**이라 이 경로는 단위 테스트로만 확인했다. **빠진 것**: 경고 풀이 PR 재생 신규 경고만 읽고 E1의 V⁺ 잔존 경고를 넣지 않아 실제 코드 P̂·eFPR(RQ2c)은 아직 추정할 수 없다(MN-03). FB/100 구간은 BR을 고정값으로 본다 |
| G1 사람 검증 | 양식만 | `labels/g1-verification.jsonl` 형식만 정했다. 도구 결과를 본 뒤라 v0.2 표본에는 맹검 조건이 깨졌다 |
| H1(OWASP-실제 상관) | 미실행 | 셀 12개 이상 필요(§2.2). E1 표본이 작아 CWE별 Recall_fix 셀을 채우지 못한다 |
| Opengrep, Bandit 실제 실행, MoreFixes | 미실행 | 시간 우선순위. Bandit 어댑터 코드는 있으나 실제 실행하지 않았다 |
| LLM | 해당 없음 | 이 프로젝트는 LLM을 쓰지 않는다(§3.2). 실제 모델 결과 없음 |

**새 clone 검증(2026-11-30)**: 로컬 저장소를 `/private/tmp/claude-501` 아래로 새로 clone하고 README 명령으로 설치(`uv sync --frozen`), 전체 테스트, 합성 샘플(재실행 바이트 동일), 데이터 내려받기(`fetch ghsa|git|dataset`, `ingest`, `sample`, `meta`, `fetch repos`)와 세 실험을 실행했다. CodeQL 번들 단계는 `--accept-codeql-terms` 없이 실행하면 멈추는 것만 확인했고, 약관 동의는 저장소 소유자의 결정이라 대신하지 않았다. 번들은 이미 sha256을 확인한 사본을 연결했다. 결과: 선택된 대상 14건이 바이트 단위로 같았다(GitHub 메타데이터 중 저장소 2개의 크기·push 날짜만 바뀜). **E2 `benchmark.json` 동일. E3 `friction.json`·`new_alerts.jsonl` 동일. E1은 Semgrep JS 경고 13건(약 6,100건 중)이 달라** 1차 지표는 같고 민감도 표 한 칸(`semgrep:all` file/any 21.4% ↔ 28.6%)이 달랐다. 같은 스냅샷을 Semgrep으로 연달아 돌려도 결과 수가 349·351·351(`-j 1`: 373·373·367)로 바뀌었다. 규칙별 시간 제한(이미 끔)과 무관하고, `--verbose`에 시간 초과나 fixpoint 메시지가 없어 원인은 확인하지 못했다 ⚠️. 대응(미구현): 같은 스냅샷 3회 실행 후 교집합·합집합으로 민감도를 보고(§10.4).

**v0.2 구현 검토 반영 후 재검증(2026-11-30, HEAD `62f70b9`)**: 새 clone(작업 로그는 clone 밖)에서 README 명령을 다시 실행했다. 설치, 테스트 143개 통과, 합성 샘플 재실행 바이트 동일, `fetch`·`ingest`·`sample`·`meta`·`fetch repos`(CodeQL은 약관 플래그 없이 멈추는 것만 확인하고 확인된 번들을 연결). E2(컨테이너, 73 s): `benchmark.json`이 공개 수치와 같음. E1(호스트, 983 s, 부하 평균 약 50): 1차 지표와 우연 수준 모두 같고, Semgrep JS 경고 13건(6,127건 중) 차이로 민감도 표의 `semgrep:all`·`semgrep+codeql-ext` file/any 칸만 달랐다(위의 비결정성). E3(호스트, 1,056 s): `prs.jsonl`·`new_alerts.jsonl` 동일. 세 보고서 모두 커밋 `62f70b9`, 수정된 추적 파일 0으로 찍혔다. 결과 디렉터리는 `/private/tmp/claude-501/cpb-v02fix-final-1796022294/ci-policy-bench/results/`(저장소 밖)이다.

**v0.2 실행 중 발견한 문제와 조치**(재발 방지 테스트 포함)

| 문제 | 증상 | 조치 |
|---|---|---|
| 컨테이너 SARIF 경로 | Semgrep이 `/src/app.py` 같은 게스트 경로를 써서 OWASP에서 Semgrep 경고가 0건으로 정규화됨 | 어댑터가 SARIF 기준 경로(`/src`)를 알려 준다 |
| Semgrep 버전 확인 대기 | `--network none`에서 `semgrep --version`이 약 2분 멈춤 | `SEMGREP_ENABLE_VERSION_CHECK=0`, `SEMGREP_SEND_METRICS=off`(호스트에서도) |
| CodeQL JS/TS 추출 실패 | Python 이미지에서 "Could not start Node.js" | JS/TS는 Node.js 이미지(digest 고정) |
| 규칙 생성일 계산 300 s | 규칙 파일 1,918개마다 `git log --follow`, 같은 checkout을 도구마다 반복 | checkout당 한 번, 스레드 8개(17 s). `--follow` 없는 단일 이력 순회는 143개 규칙의 날짜가 달라 쓰지 않음 |
| 호스트 Semgrep 0개 파일 | 스냅샷이 이 저장소의 gitignore된 `work/` 아래 → Semgrep이 바깥 저장소의 무시 규칙 적용. `--no-git-ignore`로도 62개 중 14개 파일이 빠짐 | git 작업 트리 안이면 스냅샷을 바깥 임시 디렉터리에 둔다. 잘못된 캐시는 손으로 지웠다 |
| 대상 언어 없는 스냅샷의 CodeQL | PR 재생에서 JS CodeQL이 Python 저장소에서 "실패" → PR 15/20 제외 | 스냅샷에 있는 언어의 도구만 실행, 나머지는 `na` |
| 캐시의 절대 경로 | 호스트 도구는 임시 스냅샷 경로를 절대 경로로 쓴다 → 캐시 적중 시 base·head 경로가 달라 PR당 신규 경고 6 → 130 | 캐시가 스냅샷 루트를 저장하고 적중 시 현재 루트로 바꾼다. 루트가 없는 항목은 지웠다 |
| Semgrep 규칙별 시간 제한에 따른 비결정성 | 같은 커밋의 E1을 두 번 돌리니 Semgrep 경고 473건이 달랐다(큰 축소 파일 `ace.js` 등, 양방향). 기본값은 규칙당 파일 5초, 3회 초과 시 파일 건너뜀이라 결과가 부하에 따라 바뀐다. CodeQL은 같았다 | `--timeout 0 --timeout-threshold 0`(전체 실행은 `timeout_s`로 제한). 스캔 플래그를 도구 지문에 넣어 다른 플래그의 캐시를 쓰지 않는다 |
| 공유 VM 경합·데몬 정지 | 다른 작업(kind 클러스터, 다른 세션의 CodeQL)과 VM 공유, `/_ping` 무응답 약 25분 | 실행 캐시, 호스트 대체 경로. 다른 세션의 컨테이너와 VM은 건드리지 않았다 |

## 10. 언어, 의존성과 재현성

### 10.1 언어 선택 근거

**주 언어: Python 3.12+** (v0.1 지원 범위 3.12~3.14, `pyproject.toml`의 `>=3.12,<3.15`. 로컬에서 3.12와 3.14로 테스트했고, CI 매트릭스는 3.12·3.13·3.14다)

| 근거 | 설명 |
|---|---|
| 오케스트레이션 성격 | 분석은 외부 도구(Semgrep/Opengrep/CodeQL CLI)가 하고, 이 프로젝트는 실행 관리, SARIF 처리, 통계를 한다. 처리량보다 표현력과 데이터 처리 생태계가 중요하다 |
| 데이터셋 접근 | CVEfixes와 MoreFixes가 SQL 덤프/SQLite와 Python 수집 코드로 배포된다 ✅(README). 같은 언어에서 읽기가 가장 단순하다 |
| 분석과 통계 | 부트스트랩과 정확 검정을 한 언어에서 처리한다. v0.1은 표준 라이브러리로 구현했다(§9.4). 규모가 커져 DuckDB/Polars나 SciPy를 도입하면 그 시점에 라이선스를 확인하고 lock에 고정한다 |
| 기여 장벽 | 보안 연구자에게 익숙하다(일반 지식) |
| Bandit | Bandit 자체가 Python 패키지다 ✅ |

**의존성 원칙**

- 런타임 의존성을 최소로 한다. git은 라이브러리 대신 **git CLI**를 subprocess로 쓴다(동작이 명확하고 버전 고정이 쉽다).
- SARIF는 직접 파싱한다. JSON 스키마(Errata 01 스키마 ✅) 검증은 계획이며 v0.1은 구조 확인만 한다(§9.4). `sarif-om`(MIT ✅)은 마지막 갱신이 2024년이라 필수 의존성으로 두지 않는다.
- 함수 경계 계산: tree-sitter와 언어 문법 패키지 후보(모두 MIT ✅. `py-tree-sitter` 최신 v0.27.0, 2026-11-23 ✅). Python 바인딩과 문법 패키지의 호환 버전은 도입 시 lock으로 고정한다.
- 모든 Python 의존성은 `uv.lock`으로 고정한다. 카피레프트 의존성은 import하지 않는다. v0.1의 의존성 라이선스는 PyPI 메타데이터로 손으로 확인해 NOTICE에 적었다(자동 점검 CI는 미구현).

검토했지만 고르지 않은 대안: **Go**(배포는 쉽지만 통계와 데이터 처리 생태계가 약함), **Rust**(성능 이점이 병목과 무관함).

### 10.2 고정(pinning) 대상

| 대상 | 고정 방식 |
|---|---|
| 분석 엔진 | 정확한 버전(작성일 기준: Semgrep `1.187.0`, Opengrep `2.1.0`, CodeQL CLI `2.27.6`, Bandit `1.9.4`, gosec `v2.30.0` ✅). 결과 발표 사이에는 바꾸지 않는다. **버전 변화 실험**(같은 정책, 다른 엔진 버전)은 별도 실험으로 한다 |
| 규칙/쿼리 | 규칙 저장소 커밋 SHA, CodeQL 쿼리 팩 이름 + 버전 + 팩 lock |
| 데이터셋 | 버전/DOI(Zenodo) + 파일 sha256 |
| 대상 저장소 | 커밋 SHA. 저장소가 사라지면 해당 항목을 "unavailable"로 기록(재현 범위 축소를 보고) |
| CWE | **4.21**(2026-10-28, Schema 7.x) ✅ + XML/JSON 파일 sha256. 5.0(Schema 8.0)이 같은 날 나왔지만 하위 호환을 깨는 스키마 변경이라, 도구 규칙 메타데이터의 CWE 태그와 기존 파서 호환성을 고려해 4.21로 시작한다. v0.6에 5.0 전환 여부를 재검토하고, 전환하면 같은 결과를 두 버전으로 다시 계산해 차이를 보고한다 |
| SPDX License List | 목록 버전(조회일 2026-11-29의 `licenseListVersion`)과 `licenses.json` sha256 |
| 컨테이너 | 베이스 이미지 digest. 도구 설치는 버전과 체크섬을 검증 |
| 하드웨어 | CI Overhead 측정용 참조 사양(예: 4 vCPU, 16 GB RAM, SSD. 흔한 호스팅 CI 러너와 비슷한 수준으로 잡되 정확한 사양은 v0.0에서 확정)을 고정하고 매니페스트에 기록 |
| 난수 | 표본 추출, 분할, 부트스트랩 시드를 `experiments/*.yaml`에 기록 |

### 10.3 컨테이너와 격리

- 도구는 컨테이너 안에서 **네트워크를 끄고** 실행한다. 규칙과 쿼리 팩은 미리 내려받아 마운트한다. 도구가 원격으로 지표를 보내거나 규칙을 받는 일을 막고, 오프라인 재현성을 보장하기 위해서다.
- 대상 저장소 코드는 신뢰하지 않는 입력으로 다룬다. v0.1~v0.2는 빌드가 필요 없는 언어만 쓴다. v0.3 Java에서 CodeQL이 빌드를 요구하면 빌드 스크립트가 실행되므로 별도 샌드박스(네트워크 차단, 읽기 전용 루트, 자원 제한)를 쓴다. CodeQL의 빌드 없는 추출 모드(`build-mode none`)는 Java를 지원한다 ✅(§14.1). 다만 `autobuild`와 추출 결과가 다를 수 있어 §8.1처럼 민감도 축으로 비교한다.
- **CodeQL 쿼리 팩은 오프라인에서 쓸 수 있게 미리 고정한다**: `github/codeql-action` 릴리스 `codeql-bundle-v2.27.6`에 플랫폼별 번들(`codeql-bundle-osx64.tar.gz` 등)과 체크섬 파일이 있다 ✅. 태그 `codeql-cli/v2.27.6`의 쿼리 팩 버전은 `codeql/python-queries` 1.9.2, `codeql/javascript-queries` 2.5.2다 ✅. 실험 설정은 `pack@version:path` 형식(공식 문서의 query specifier `scope/name@range:path` ✅)으로 이 버전을 적는다. 번들 안의 팩만으로 네트워크 없이 `database analyze --no-download`가 되는 것을 v0.2에서 확인했다 ✅(구현 검토 m-11 해소, §9.5).
- **v0.2 구현**(§9.5): `docker run --rm --network none --read-only`, 호출자 uid, tmpfs `/tmp`(HOME), 스냅샷과 규칙·번들은 읽기 전용, 출력 디렉터리만 쓰기. 이미지는 digest로 고정한다(Semgrep 공식 이미지, Python·Node.js 기본 이미지). 런타임은 Docker 호환(`CPB_DOCKER`, `CPB_DOCKER_HOST`). 대상 저장소의 빌드는 하지 않는다(Python, JS/TS `build-mode none`). 컨테이너를 쓸 수 없을 때를 위한 호스트 대체 경로(`CPB_NO_CONTAINER=1`)는 네트워크 격리가 없으므로, 어떤 실행이 호스트였는지 매니페스트의 도구 지문으로 구분한다.
- **CodeQL CLI는 공개 이미지에 넣지 않는다**(약관상 재배포 금지 ✅). `cpb fetch codeql`(`specs/tools/codeql-bundle-2.27.6.yaml`)은 버전과 sha256을 고정하고, `--accept-codeql-terms`로 사용자가 약관을 읽고 동의했음을 명시적으로 확인해야만 내려받는다.

### 10.4 실행 매니페스트와 결정론

- 모든 실행은 `results/<run_id>/manifest.json`을 남긴다: `tools.lock.yaml` 해시, 데이터셋 해시, 대상 SHA 목록, 실행 명령, 시드, 하드웨어, 시작/종료 시각, 저장소 git 커밋(저장소 생성 후).
- 채점 단계(match/score/policy-eval/stats)는 결정론적이어야 한다. 같은 입력에 바이트 단위로 같은 출력(키 정렬 JSON, 정렬된 Parquet)을 내는지 CI에서 검사한다.
- 도구 실행 자체가 비결정적인지(병렬 처리 순서 등) 같은 스냅샷을 3회 실행해 경고 집합 일치도를 측정하고 보고한다. v0.2 관찰은 다음과 같다(기록은 §9.5).
  - Semgrep CE 1.187.0은 기본 규칙별 시간 제한 때문에 실행마다 경고가 크게 달랐다(473건).
  - 시간 제한을 끈 뒤에도 소수가 달랐다(E1 전체 13건, 한 스냅샷에서 최대 6건).
  - CodeQL 2.27.6과 grep은 같았다.
- **3회 실행 보고 규칙(v0.3 구현)**: 도구 설정의 `repeat: k`(홀수)는 스냅샷마다 k번 실행한다. v0.3은 Semgrep CE와 Opengrep에 k=3을 쓴다.
  - **1차 수치**: k번 중 과반에서 나온 경고 집합으로 채점한다.
  - `scores.json`의 `repeat`와 보고서 "Repeated runs" 절에는 두 가지를 적는다.
    - 각 실행의 경고만으로 채점한 점추정(Recall_loc·Recall_fix·RAR의 실행별 값, 최솟값~최댓값)
    - 도구별로 "모든 실행에 나오지는 않은 경고" 수와 "소수 실행에만 나온 경고" 수
  - E2·E3도 같은 규칙을 쓴다(`runner.ToolSet`). 실행 기록에 반복 수와 불안정 경고 수가 남고, 시간은 1회 평균이다.
- **실행 캐시 키의 범위(v0.3 변경)**: v0.2는 패키지 전체 소스 해시를 캐시 키에 넣었다(구현 검토 MJ-03). 캐시 항목은 "도구 하나가 커밋 하나에 낸 SARIF 원본"이라, 이를 바꿀 수 있는 코드는 어댑터(`tools/`)와 스냅샷 생성(`snapshot.py`)뿐이다. v0.3은 그 두 곳의 해시만 키에 넣는다. 채점·보고서·advise 코드를 고쳐도 여러 시간 걸린 E1 도구 실행을 버리지 않기 위해서다. 실행 ID와 매니페스트는 여전히 패키지 전체 해시를 쓴다.
- **긴 실행**: 시간 상한이 없는 실행(E1 전체 약 300건)은 중단해도 같은 명령으로 이어 간다. 끝난 도구 실행은 캐시에서 읽는다. CVE·PR이 끝날 때마다 진행 줄을 표준 오류에 쓴다. CodeQL DB는 커밋의 모든 스위트가 끝나면 지운다(`keep_codeql_db: true`면 남김).

### 10.5 연산, 저장, 공수 예산

**확인된 원천 데이터 규모** ✅(Zenodo API, README)
- CVEfixes v1.0.8: zip 12,708,711,268 B(약 12.7 GB). CVE 11,873건, 프로젝트 4,249개, 수정 커밋 12,107개.
- MoreFixes 2026-06-20: SQL 덤프 3,472,298,400 B(약 3.5 GB) + 패치 zip 3,000,621,180 B(약 3.0 GB).

**모르는 것(v0.0에서 측정)**: 필터 후 Python·JS/TS에 남는 CVE 수, 스냅샷당 CodeQL DB 생성 시간과 크기, 도구별 분석 시간, 클론 크기 분포. 그래서 v0.0 규모 산정(§13)을 v0.1 앞에 둔다.

**v0.0 측정 방법**
1. 필터 단계별로 남는 CVE 수를 센다(도구 실행 없이 메타데이터만으로).
2. 언어별 무작위 20개 CVE(총 40개, V⁻·V⁺ 80개 스냅샷)에 모든 도구를 실제로 실행해 스냅샷당 벽시계 시간, 최대 메모리, 디스크(클론 + DB + SARIF)를 잰다.
3. 2의 분포(중앙값, p90)에 1의 수를 곱해 총 CPU 시간과 디스크를 외삽한다.

**예산 상한(초기값, v0.0 결과로 사전 등록 전에 확정)**

| 항목 | 상한 | 넘을 때의 규칙 |
|---|---|---|
| 하드웨어 | 개인 워크스테이션 1대(예: 16코어, 64 GB RAM) + 외장 SSD 2 TB. 클라우드 비용은 v0.x에서 0을 목표로 한다 | — |
| 벽시계 시간(E1, 마일스톤당) | 14일 연속 실행 | 언어별 test 세트를 **프로젝트 단위 층화 무작위 추출**로 줄인다. 추출 비율과 시드를 사전 등록에 적는다 |
| 디스크(작업 공간) | 1.5 TB | CodeQL DB는 SARIF 추출 후 지운다(재현은 DB 재생성으로). 클론은 얕은 클론(필요 커밋만 fetch)을 쓴다 |
| 단일 저장소 | 클론 2 GB 또는 대상 언어 500 KLOC 초과 시 제외 | 제외 수를 보고한다(선택 편향 점검) |
| 사람 판정(1인) | 마일스톤당 약 80시간 | G1 검증 200건/언어, G3 층 수를 먼저 줄이고, 줄인 사실을 보고한다 |

**1인 기준 공수 추정(대략, v0.0 후 갱신)**: v0.0 2주, v0.1 6~8주, v0.2 6주, v0.3 8주, v0.4 6주, v0.5 4주. v0.1 범위가 크다는 검토 의견을 받아들여, v0.1의 Bandit·grep 기준선 외 어댑터는 Semgrep과 CodeQL 두 개로 제한하고, OWASP·Opengrep·판정 도구는 v0.2로 넘긴다(§13).

**LLM 비용**: 0이다. 파이프라인 어디에도 LLM을 쓰지 않는다(§3.2).

**비용 추정(추정치, 단가 조회일 2026-11-29)**: 실제 계획은 개인 워크스테이션이라 현금 비용 목표는 0이다. 아래 표는 "같은 작업을 호스팅 CI 러너에서 돌리면 얼마인가"를 보여 주는 **환산 추정치**다. 시간 가정은 아직 측정하지 않은 값이므로, **v0.0 파일럿(언어별 20 CVE) 측정 후 이 표를 갱신**하고 사전 등록 전에 고정한다.

가정(모두 ⚠️ 미측정):
- E1(v0.1): 필터 후 Python + JS/TS CVE 1,500건 → 스냅샷 3,000개(V⁻, V⁺).
- E3(v0.3): 마찰 표본 30개 저장소 × PR 200개 × 2(base, head) = 스냅샷 12,000개.
- 4코어 러너에서 스냅샷 하나의 전체 도구 실행 시간 17.5분 = Semgrep 3 + CodeQL DB 생성 6 + CodeQL 스위트 2개 × 4 + Bandit 0.5 + grep 0.2(반올림 포함, 근사).
- 코어 수에 따른 시간: 2코어는 4코어의 2배, 8코어는 0.5배로 가정(선형 가정이라 8코어 쪽은 낙관적이다).
- E3t: 언어 2개 × PR 50개 × 정책 8개 × 6회(cold 3 + warm 3) × 평균 8분 = 38,400분. 참조 하드웨어(4 vCPU)에서만 잰다.

| 항목 | 4코어 기준 분 | Linux 2-core $0.006/분 | Linux 4-core $0.012/분 | Linux 8-core $0.022/분 |
|---|---|---|---|---|
| E1 (3,000 스냅샷) | 52,500 | 105,000분 → **$630** | **$630** | 26,250분 → **$578** |
| E3 (12,000 스냅샷) | 210,000 | 420,000분 → **$2,520** | **$2,520** | 105,000분 → **$2,310** |
| E3t (시간 측정) | 38,400 | — | **$461** | — |

- 단가 출처: GitHub Docs "Actions runner pricing"(`docs.github.com/en/billing/reference/actions-runner-pricing`, 조회 2026-11-29 ✅). 같은 문서 계열은 공개 저장소의 표준 GitHub 호스팅 러너 사용을 무료로, 대형 러너(larger runners)는 공개 저장소에서도 유료로 적는다 ✅. 이 표의 4·8코어는 대형 러너 단가다.
- 디스크·저장 비용은 로컬 SSD 기준이라 표에 넣지 않았다.

**참고: LLM 탐지기를 붙인다면(v1.0 이후, §15-7)**. v0.x에서는 쓰지 않는다. 시간 홀드아웃 평가 규모를 미리 가늠하려는 추정치다.

가정(⚠️ 미측정): 홀드아웃 CVE 500건 × 스냅샷 2개 × 변경 파일 3개 = **호출 3,000회**. 호출당 입력 12,000 토큰(파일 본문 + 지시문), 출력 1,500 토큰.

| 모델 | 입력 $/MTok | 출력 $/MTok | 계산 | 표준 | Batch(50% 할인) |
|---|---|---|---|---|---|
| Claude Opus 5.5 | 4 | 20 | 3,000 × (12,000 × 4 + 1,500 × 20) / 10⁶ | **$234** | $117 |
| Claude Sonnet 5.5 | 2 | 10 | 3,000 × (12,000 × 2 + 1,500 × 10) / 10⁶ | **$117** | $58.5 |
| Claude Haiku 5.5(프롬프트 ≤ 100K) | 0.10 | 0.50 | 3,000 × (12,000 × 0.10 + 1,500 × 0.50) / 10⁶ | **$5.85** | $2.93 |

- 단가 출처: Claude Docs "Pricing"(`platform.claude.com/docs/en/about-claude/pricing`, 조회 2026-11-29 ✅). Batch API 50% 할인도 같은 문서 ✅. 캐시와 데이터 거주지 배수(US 전용 1.1배)는 넣지 않았다.
- 실제로 LLM을 도입하면 파일럿 100회 호출로 토큰 수를 잰 뒤 이 표를 갱신한다.

## 11. 윤리와 안전

### 11.1 원칙

- **허가된 대상만**: OSI 승인 라이선스의 공개 저장소만 분석한다. 그 라이선스는 소스 코드 열람과 분석을 허용한다. CodeQL은 약관상 허용된 용도(학술 연구, OSI 코드베이스)로만 쓴다.
- **실데이터 금지**: 회사 코드, 비공개 저장소, 실제 운영 CI 로그, 실제 개발자 행동 데이터(비공개 code scanning 경고, 내부 분류 기록)는 쓰지 않는다. 타인 저장소의 code scanning 경고 API는 권한이 필요하므로 접근하지 않는다 ⚠️(API 권한 요건 미확인이나 정책상 쓰지 않음).
- **비개입**: 대상 프로젝트에 PR, 이슈, 코멘트, 스타, 포크를 만들지 않는다. GitHub API는 인증된 개인 토큰의 요청 한도 안에서 쓰고, 클론은 캐시해 반복 요청을 줄인다.
- **개인정보 최소화**: 커밋 작성자 이름과 이메일은 수집하지 않는다. 내려받은 CVEfixes/MoreFixes 덤프에 들어 있는 작성자 정보와 코드 본문은 ingest 단계의 허용 컬럼 변환으로 버리고, 테스트로 검사한다(§4.5-5). PR 재생에서도 작성자 정보 없이 SHA만 쓴다. 결과에 개별 개발자를 식별하거나 평가하는 지표를 만들지 않는다.
- **이미 공개된 취약점만 다룬다**: G1은 공개 CVE와 이미 배포된 수정 커밋만 쓴다. 공개 결과에는 위치 메타데이터만 넣고 악용 방법(PoC)은 넣지 않는다.

### 11.2 공개물 정제

- SARIF 코드 조각 제거(§4.5-7), 규칙 메시지 문구 제거(규칙 ID만).
- 마찰 표본 저장소의 결과는 저장소 단위로 순위를 매기거나 "가장 보안이 나쁜 프로젝트" 같은 표현을 쓰지 않는다. 집계만 공개하고 저장소별 상세 결과는 연구 재현용으로만 제공한다.

### 11.3 미공개 취약점 발견 시 절차

1. 판정 데이터에서 해당 경고를 `embargo`로 표시하고 공개 결과에서 제외한다.
2. 대상 프로젝트의 `SECURITY.md` 또는 GitHub 비공개 취약점 신고(Private vulnerability reporting) 경로로 조정된 공개(coordinated disclosure)를 한다. 기본 공개 유예는 90일이다.
3. 신고하기 전에 사람이 재현성을 확인한다(코드 실행 없이 정적 추론으로. 실행 검증이 필요하면 로컬 격리 환경에서만).
4. 프로젝트 `SECURITY.md`(v0.1)에 이 절차를 적는다.

## 12. 위험, 한계와 타당성 위협

| 위협 | 설명 | 대응 |
|---|---|---|
| **CVE-커밋 레이블 잡음** | 수정 커밋이 아니거나, 뒤섞인 커밋이거나, CWE가 틀린 경우. 같은 수집 방식의 CVEfixes에서도 함수 단위 레이블 정확도 51.7%가 보고되었다(Chen et al., §5.2) | 필터 + 언어별 200건 사람 검증 + **검증 하위 집합을 공동 1차 보고**(§6.5) |
| **수정 위치 ≠ 취약 위치** | 수정은 다른 곳(호출부, 검증 함수)에서 이뤄질 수 있다. 도구는 싱크에 경고한다 | (line, func, file) 민감도 + 데이터 흐름 도구는 경로상 위치(SARIF `codeFlows`)도 매칭에 쓰는 변형(v0.3) |
| **L의 비보안 변경과 우연 일치** | 수정 커밋에는 리팩터링·포맷 변경이 섞여 L이 커진다. 경고 밀도가 높은 도구는 우연히 L과 겹친다 | 치환 기준선 B1로 우연 수준을 함께 보고(Excess_loc). 사람 검증 표본에서 L 정밀도 측정과 L_core 기준 지표(§6.1-4) |
| **잔존 판정의 정의 의존성** | "수정 후 같은 경고가 남았는가"의 정의가 Recall_fix와 H2를 좌우한다 | 줄 대응 기반 단일 정의(§7.1), 골든 테스트 G-1~G-8, 지문 방식은 민감도 분석(§8.4), 사람 판정으로 정확도 측정 |
| **CWE 대응의 자의성** | 규칙 CWE 태그가 없거나 거칠다 | strict/family/any 3단계 보고, 대응표 공개와 버전 관리 |
| **잔존 경고의 해석** | 잔존은 오탐일 수도, 불완전한 수정일 수도 있다 | RAR은 CVE 단위 잔존 비율로만 해석. 잔존 경고 표본을 판정해 원인 비율 보고 |
| **마찰의 대리 지표 한계** | 실제 개발자 반응(무시, 수정, 억제)을 관찰하지 못한다. 판정자 판단은 개발자 판단과 다르다 | 한계 명시. 억제 주석 채굴을 관찰 지표로 보완. 사용자 연구는 v1.0 이후(윤리 심의 필요) |
| **FBR 퇴화** | TP-sec이 드물면 FBR ≈ 1이 되어 마찰 축이 BR로 축소된다 | 사전 규칙으로 퇴화 판정, BR·Block Precision 경계 병행 보고(§7.3) |
| **두 축의 모집단 분리** | 파레토 경계의 탐지 축(CVE 스냅샷)과 마찰 축(마찰 표본 PR 흐름)이 다른 저장소 집합에서 나온다 | 해석 범위를 "나란히 놓은 비교"로 한정, 동일 모집단 보조 경계(v0.4)(§7.4) |
| **PR 재생의 비현실성** | 과거 PR은 정책이 없던 상태에서 작성되었다. 정책이 있었다면 개발자 행동이 달랐을 것이다(반사실) | "그 시점에 정책을 켰다면 처음 맞닥뜨렸을 마찰"로 해석 범위를 한정 |
| **diff 정책의 탐지율** | VCC 정답이 없어 도입 시점 탐지율을 잴 수 없다 | H5 보류, diff 정책 탐지율은 근사로만 표시(§6.6) |
| **합성 벤치마크 과적합** | 도구 개발자가 OWASP Benchmark에 맞춰 조정했을 수 있다 | 실제 CVE와 함께 보고, H1로 직접 검증. JS/TS·Go는 합성 대응이 없어 H1 대상에서 빠진다 |
| **도구·규칙 버전 의존성** | 규칙은 자주 바뀐다. 결과는 특정 시점의 스냅샷이다 | 버전 고정 + 버전 변화 실험 + 결과에 날짜 명시 |
| **동결 규칙(대안 경로)** | Semgrep 허가를 받지 못하면 Semgrep 계열은 2024-12-13 스냅샷만 공개한다. 현재 규칙과 다르다 | 시점 정합 비교와 현행 비교를 구분하고, 결론 범위를 "2024-12 공개 규칙"으로 한정(§4.5-2) |
| **CodeQL 추출 모드** | Java의 `build-mode none`은 `autobuild`와 추출 결과가 다를 수 있다 | 추출 모드를 민감도 축으로 두고 차이 보고(§8.1) |
| **선택 편향** | CVE가 있는 프로젝트, GitHub에서 유지되는 비미러 저장소, OSI 라이선스, 빌드 없는 언어, 크기 상한으로 치우친다 | 필터 단계별 탈락 수와 층별 결과 보고, 결론의 범위를 표본 범위로 한정 |
| **데이터 누수(규칙 측)** | 규칙 작성자가 특정 CVE를 보고 규칙을 만들었거나, 그 CVE 코드를 테스트 픽스처로 넣었다면 그 CVE의 탐지는 과대평가된다 | **v0.1부터** 규칙 생성일과 CVE 공개일 비교, Recall_fix^pre를 공동 1차 지표로 보고, 픽스처 누수 표시(§7.1) |
| **판정자 편향** | v0.1~v0.3은 판정자가 1명이고 가설 작성자이기도 하다 | 맹검 판정 도구, 2인 독립 판정 ≥ 20% 전에는 "예비" 표시, κ·PABAK·AC1 보고(§6.3) |
| **사전 등록 후 변경** | 결과를 본 뒤 판정 규칙을 바꿀 유혹 | test 실행 전 공개 등록, 변경은 "등록 후 변경"으로 표시(§2.2) |
| **라이선스와 약관** | Semgrep Rules License의 "내부 사업 목적" 제한, CodeQL 약관의 용도와 자동 DB 생성 범위 제한 | §4.5 정책. v0.0에 Semgrep과 GitHub에 문의. 대상 저장소를 CodeQL 약관 (iii) 요건으로 필터 |
| **연산 비용** | CVE 수천 건 × 2 스냅샷 × 도구 수 × CodeQL DB 생성 | v0.0 규모 산정, 예산 상한과 축소 규칙(§10.5), 사후 필터, 캐시 |
| **1인 프로젝트** | 독립 판정자, 리뷰어 확보가 어렵다 | v0.1 범위 축소, v0.2부터 2인 판정 표본 확보 시도, 판정 가이드 공개 |
| **자체 매칭 로직 버그** | 지표가 매칭 코드 정확성에 의존한다 | 골든 테스트(§7.1), OWASP 공식 스코어카드와 교차 검증 |

## 13. 로드맵

각 마일스톤의 **완료 기준(DoD)**을 함께 적는다.

### v0.0: 규모 산정과 사전 준비 (약 2주)
- Semgrep, Inc.와 GitHub에 연구 목적 사용과 결과 공개 범위 문의 발송(§4.5-2, §4.5-3).
- CVEfixes v1.0.8(버전 DOI 10.5281/zenodo.13118970) 내려받기, ingest 허용 컬럼 변환, 필터 단계별 남는 수 집계.
- 언어별 20개 CVE 파일럿으로 도구별 시간·메모리·디스크 측정, 예산 외삽(§10.5). Semgrep SARIF의 4등급 심각도 표현, CodeQL diff 분석 기능 유무 확인.
- 시간 홀드아웃 분리와 봉인(§6.1-6).
- **DoD**: 규모 산정 보고서(필터 단계별 수, 스냅샷당 비용 분포, 총 예산 추정)와 확정된 예산 상한, 문의 발송 기록이 있다.

### v0.1: 기반과 RQ1 파일럿 (Python, JS/TS)

> **진행 상태(2026-11-29)**: 파이프라인 코드와 오프라인 합성 샘플은 동작한다. 실제 데이터 실행, 사전 등록, G1 사람 검증, 컨테이너는 아직이다. 항목별 상태는 §9.4.

- 문헌 조사 정리, 미확인 항목(§14) 중 v0.1 범위 해소.
- 필터, 수정 위치 L과 줄 대응 map, dev/test 분할(프로젝트 단위). 사람 검증 표본(언어별 200건, 도구 실행 전).
- 도구 어댑터: Semgrep CE + semgrep 규칙(§4.5-2 경로에 따른 SHA), CodeQL(default, security-extended), Bandit, grep 기준선(B2).
- SARIF 정규화, 코드 조각 제거, 매칭(§6.4), 잔존 판정(§7.1), Recall_loc/Recall_fix/RAR, 치환 기준선 B1, 규칙 생성일과 Recall_fix^pre, 픽스처 누수 표시, 클러스터 부트스트랩.
- 골든 테스트 G-1~G-8, `tools.lock.yaml`, 실행 매니페스트, 결정론 CI, 컨테이너(CodeQL 미포함).
- **사전 등록**(§2.2) 후 test 세트 실행.
- **DoD**: `cpb run experiments/v0.1-recall.yaml` 한 번(내부적으로 select → run → score → report를 차례로 실행)으로 정책별 Recall_loc/Recall_fix/RAR/Recall_fix^pre 표(CI와 우연 수준 포함)가 나온다. 같은 커밋에서 다시 실행하면 같은 수치가 나온다. H2와 H4(탐지)의 판정 결과가 전체 집합과 검증 하위 집합에서 각각 나온다.

### v0.2: 오탐과 합성 벤치마크

> **진행 상태(2026-11-30)**: 계획을 앞당겨 실제 데이터·실제 도구로 E1(GHSA 표본 14건), E2(OWASP Python), E3(PR 재생 파일럿)을 실행했다. 판정 도구는 있으나 판정은 0건이라 P̂·eFPR·FBR은 없고, BenchmarkUtils 교차 검증, H1, MoreFixes, Opengrep은 하지 않았다. 따라서 아래 DoD는 충족하지 않았다. 항목별 상태는 §9.5.
- OWASP Benchmark Python/Java 채점(G2), BenchmarkUtils와 교차 검증. **H1(Python) 검정**.
- MoreFixes로 규모 확대, Opengrep 엔진 어댑터(2024-12 스냅샷 규칙).
- 판정 가이드(`docs/triage-guide.md`), 맹검 판정 도구, 경고 풀 층화 표본 판정, 2인 독립 판정 표본(≥ 20%) 확보 시도.
- 잔존 경고 원인 판정, 지문 방식 정확도 측정.
- **DoD**: RQ2 표(합성 Youden + 실제 P̂ + RAR)와 판정 데이터 카드가 공개된다. 2인 판정 조건을 채우지 못하면 P̂와 eFPR은 "예비"로 표시해 공개한다.

### v0.3: 마찰(PR 재생)과 Java
- 마찰 표본 선정(Scorecard 층화), PR 재생, Alerts per PR, BR, FBR(다중 대치), 시간 측정 하위 표본(E3t)으로 CI Overhead.
- 억제 주석 채굴(E5).
- Java 추가(Project KB 하위 집합, `build-mode none`과 `autobuild` 비교). **H1(Java) 검정**.
- **DoD**: RQ3 지표가 정책별로 나오고, CI Overhead가 참조 하드웨어에서 실제 정책 구성으로 측정된다. FBR 퇴화 판정 결과가 보고된다.

### v0.4: 정책 트레이드오프
- 정책 공간 Π 전체 평가, 파레토 경계와 경계 소속 확률, U_λ, 조합 이득(H3, H4 마찰 포함).
- 동일 모집단 보조 경계. diff 범위 정책의 마찰 지표(H5는 VCC 소스 확정 전까지 보류). Go 추가(gosec).
- IAA 공식 측정(2인 이상, κ·PABAK·AC1 보고).
- **DoD**: 파레토 그림과 무릎점 분석이 신뢰구간과 함께 보고서에 나오고, H3 판정 결과가 나온다.

### v0.5: 일반화와 원인 분석
- 층별 분석(언어, CWE, 규모, Scorecard 구간).
- 미탐 원인 분류(규칙 없음 / 규칙 있으나 데이터 흐름 단절 / 프레임워크 모델 부재 / 추출 실패) 표본 분석.
- 잡음 보정 재현율(선택). VCC 소스 확정 시 H5 등록과 검정.
- **DoD**: 미탐 원인 분포와 층별 결과표가 공개된다.

### v0.6~v0.9: 안정화와 외부 참여
- 새 도구 어댑터 제출 가이드(`ToolAdapter` + SARIF), 외부 도구 1개 이상 추가.
- 보고서 HTML, 정책 비교 도구("우리 팀 λ로 추천 정책 보기").
- 엔진/규칙 버전 변화 실험(같은 정책의 시간에 따른 변화). CWE 5.0 전환 재검토.
- 공개 피드백을 반영해 지표 정의를 확정하고 동결한다.

### v1.0: 벤치마크 동결과 공개
- 사양 동결(데이터셋 버전, 도구·규칙 버전, CWE 버전, 분할, 지표, 정책 공간). 이름은 `ci-policy-bench-1.0`.
- 기준 결과 공개, 기술 보고서 작성, CITATION.cff, 결과 아카이브(Zenodo DOI 검토 ⚠️).
- **DoD**: 외부 사용자가 문서만 보고 새 도구나 정책을 평가해 같은 조건의 점수를 얻을 수 있다.

## 14. 사실 확인 로그

확인일: 2026-11-29(초판과 개정판 모두). 방법:
- GitHub REST API: `gh api repos/<repo>`의 `license.spdx_id`와 `archived`, `/license` 원문, `/releases`, `/commits`, `/contents`.
- Zenodo REST API(`/api/records/<id>`): DOI, 게시일, 파일 크기, 레코드 라이선스.
- SPDX License List: `spdx/license-list-data`의 `json/licenses.json`.
- NIST 공식 SSDF 표(xlsx)에서 텍스트 추출.
- 공식 문서와 약관 페이지 직접 열람.
- arXiv 초록과 HTML 본문, Semantic Scholar API.
- 웹 검색(🔎 표시).

### 14.1 도구와 규칙

| 항목 | 결과 | 상태 |
|---|---|---|
| semgrep/semgrep 라이선스, 최신 릴리스 | LGPL-2.1, v1.187.0(2026-11-24) | ✅ |
| semgrep/semgrep-rules 라이선스 | Semgrep Rules License v1.0(약관 페이지 2024-12-13 갱신). 내부 사업 목적 한정, 배포·서비스 제공 금지, 수정 표시 의무, 결과물 제한 조항 없음 | ✅ |
| semgrep-rules `develop` HEAD | `a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2`(커밋일 2026-11-10) | ✅ |
| semgrep-rules 라이선스 변경 시점 | LICENSE 변경 커밋 `2a662d5bc1`(2024-12-13T16:38Z)부터 Semgrep Rules License. 직전 커밋 `0f5a85ceab…`(2024-12-13T09:04Z)의 LICENSE는 LGPL-2.1 + Commons Clause(이전 LICENSE 변경 2024-05-20) | ✅ |
| opengrep/opengrep 라이선스, 최신 릴리스 | LGPL-2.1, v2.1.0(2026-11-25) | ✅ |
| opengrep/opengrep-rules | LGPL-2.1 + Commons Clause, **archived: true**, 마지막 푸시 2025-11-28. 2025년 이전 마지막 커밋 `0f5a85ceab`(semgrep-rules 변경 직전 커밋과 같은 SHA). README "intended for research, testing & benchmarking" | ✅ |
| opengrep-rules LICENSE에 "Fork of semgrep-rules (December 13, 2024)" 문구가 있다는 검토 주장 | LICENSE 원문에서 그 문구를 찾지 못함. 포크 시점은 커밋 이력 대조로 확인 | ✅(문구 없음 확인) |
| github/codeql | MIT, 태그 v1.27.0 | ✅ |
| CodeQL CLI 약관과 최신 버전 | GitHub CodeQL Terms 원문(§4.5-3 인용 세 항목과 제한 조항), v2.27.6(2026-11-24) | ✅ |
| CodeQL `--build-mode` | `none`/`autobuild`/`manual`. `none`: C#, Java, JS/TS, Python, Ruby | ✅ |
| CodeQL `security-severity` 구간 | > 9.0 critical, 7.0–8.9 high, 4.0–6.9 medium, 0.1–3.9 low | ✅ |
| SARIF `partialFingerprints.primaryLocationLineHash` | 키 존재, GitHub code scanning이 이 키만 사용. 계산 방식: 공백·탭 제외 처음 100자 롤링 해시 + 순번(`codeql-action` `src/fingerprints.ts`) | ✅ |
| github/codeql-action | MIT, v4.39.5 | ✅ |
| Semgrep `--metrics off`, `--baseline-commit` | 둘 다 존재 | ✅ |
| Semgrep 규칙 severity | `LOW/MEDIUM/HIGH/CRITICAL`, 레거시 `ERROR/WARNING/INFO` = HIGH/MEDIUM/LOW. CLI `--severity` 문서는 `INFO, WARNING, ERROR`만 표기 | ✅ |
| Semgrep 억제 주석 | `nosemgrep`, `nosemgrep: RULE_ID`(namespace 포함), `nosem` deprecated | ✅ |
| Bandit 억제 주석 | `# nosec`, `# nosec B602, B607` | ✅ |
| gosec 억제 주석 | `#nosec [RuleList] [-- Justification]`, `//gosec:disable G101` | ✅ |
| PyCQA/bandit, securego/gosec | Apache-2.0, 1.9.4 / v2.30.0 | ✅ |
| ossf/scorecard | Apache-2.0, v5.7.0(2026-11-19), SAST 검사는 GitHub 호스팅 저장소만 | ✅ |
| microsoft/sarif-python-om | MIT, 마지막 푸시 2024-04 | ✅ |

### 14.2 데이터셋과 벤치마크

| 항목 | 결과 | 상태 |
|---|---|---|
| CVEfixes | 코드 MIT, 데이터 CC BY 4.0. v1.0.8: CVE 11,873건(2024-07-23까지), 프로젝트 4,249개, 수정 커밋 12,107개, CWE 272종. 버전 DOI 10.5281/zenodo.13118970(2024-07-28), zip 12,708,711,268 B. 개념 DOI 10.5281/zenodo.4476563. 논문 DOI 10.1145/3475960.3475985 | ✅ |
| MoreFixes | 혼합 고지(MIT/Apache-2.0/CC BY 4.0/NVD). 버전 DOI 10.5281/zenodo.20776007(2026-06-20), 개념 DOI 10.5281/zenodo.11199119, 레코드 라이선스 cc-by-4.0, SQL 3,472,298,400 B + 패치 3,000,621,180 B. PROMISE 2024 | ✅ |
| SAP/project-kb | Apache-2.0 + CC0-1.0(REUSE.toml), v1.0(2024-10-30) | ✅ |
| github/advisory-database | CC BY 4.0 | ✅ |
| ossf/osv-schema, google/osv.dev | Apache-2.0 | ✅ |
| OWASP BenchmarkJava | GPL-2.0, 릴리스 태그 1.2beta(2016), v1.2 테스트 케이스 2,740개 | ✅ |
| OWASP BenchmarkPython / BenchmarkUtils | GPL-3.0 / GPL-3.0. Python 릴리스 없음, 공식 페이지상 v0.1 preliminary 1,230개. SHA `f1291485` 정답 CSV 1,230행(취약 452), 범주 14개. 매칭 규칙은 `BenchmarkScore.compare` | ✅ |
| OWASP Benchmark 점수 | Youden 지수 0~100 정규화, 합계 행 "Average Score" | ✅ / 평균 공식 🔎 |
| OWASP Benchmark 언어 | "a Java and Python test suite" | ✅ |
| ZeoVan/MSR_20 (Big-Vul) 저장소 / ReposVul | MIT / 라이선스 없음 | ✅ |
| Juliet | SARD #111: 퍼블릭 도메인 + CC0 1.0(28,881 케이스, 112 CWE). #109 Java 1.3 with extra support: 라이선스 문구 없음 | ✅ / Java판 라이선스 ⚠️ |
| SPDX `isOsiApproved` | MIT, Apache-2.0, BSD-3-Clause, Unlicense, GPL-2.0-only: true. CC-BY-4.0, CC0-1.0, WTFPL: false | ✅ |

### 14.3 표준

| 항목 | 결과 | 상태 |
|---|---|---|
| SARIF 2.1.0 Errata 01 | OASIS Approved Errata 2023-08-28, OASIS IPR(RF on RAND) | ✅ |
| CWE 버전 | 5.0(Schema 8.0) 2026-10-28, 4.21(Schema 7.x) 같은 날, 4.19 2025-12-11, 4.18 2025-09-09 | ✅ |
| CWE 4.20 날짜 | 2026-04-30("CWE Version 4.20 Now Available", cwe.mitre.org 2026 뉴스 아카이브). 그 앞에 4.19.1이 있다 | ✅ |
| CWE Terms of Use | 연구·개발·상업 목적 무료 사용, 사본에 MITRE 저작권 표시와 라이선스 재현 | ✅ |
| SSDF v1.1 | SP 800-218, 2022-02 발행 | ✅ |
| SSDF PW.7, PW.7.1, PW.7.2, PW.8, PW.8.1, PW.8.2 문구 | NIST 공식 SSDF 표(xlsx)에서 추출 | ✅ |
| SP 800-218 Rev.1 IPD(SSDF v1.2) | 2025-12-17 공개, 의견 수렴 2026-01-30 마감 | ✅ |
| SP 800-218 Rev.1 최종본 | 2026-11-29 기준 CSRC에서 찾지 못함(최종본 URL 404) | ✅(미발행으로 보임) |
| NIST IR 8397 내용 | 2021-10, Black·Guttman·Okun. 최소 기법 11개, §2.3 code scanner, §3.6 정적 분석 보충 | ✅ |

### 14.4 선행 연구

| 항목 | 결과 | 상태 |
|---|---|---|
| Li et al. | ESEC/FSE 2023, 12.7% 탐지, 조합 70.9% 미탐 | ✅ |
| Lipp et al. | ISSTA 2022, DOI 10.1145/3533767.3534380, "miss in-between 47% and 80%" | ✅ |
| Charoenwet et al. | ISSTA 2024, 단일 SAST 52%(Flawfinder, S5 1Fn-Any), 조합 78%(541 VCC). 시나리오 Table 4, 도구별 Figure 3. 데이터 Zenodo 12653656 CC BY 4.0 | ✅ |
| Johnson et al. | ICSE 2013, DOI 10.1109/ICSE.2013.6606613 | ✅ |
| Chen et al. DiverseVul | RAID 2023, 수동 표본 레이블 검증(서론) | ✅ |
| PrimeVul Table I | BigVul 25.0, CrossVul 47.8, CVEFixes 51.7, DiverseVul 60.0(Chen et al. 재인용). Ding et al., ICSE 2025, DOI 10.1109/ICSE55347.2025.00038 | ✅ |
| Croft et al. | ICSE 2023, "20-71%", Big-Vul 0.543(n=70), Table IV Irrelevant 25% | ✅ |
| Sadowski et al. 10% 유효 오탐 기준 | Tricorder(ICSE 2015) 원문: 코드 리뷰 분석 유효 오탐 < 10%, not-useful ≥ 10% 보호 관찰, > 25% 끌 수 있음, 각주 "matches that used by other analysis platforms such as Coverity". CACM 2018은 미열람 | ✅(Tricorder) |

### 14.5 남은 미확인과 법적 해석

2026-11-29 보강 후에도 남은 항목이다. 각 항목에 확인하지 못한 이유와 다음 확인 시점을 적는다.

| 항목 | 상태 | 확인하지 못한 이유 | 다음 확인 시점 |
|---|---|---|---|
| Juliet Java판(SARD #109) 라이선스 | ⚠️ | SARD 페이지가 자바스크립트로 그려져 자동 조회에서 본문이 나오지 않았고, 이전 조회에서는 라이선스 문구가 없었다 | v0.3(Java 추가) 착수 전. 확인 전에는 쓰지 않는다 |
| CodeQL 스위트 사후 필터 동등성 | ⚠️ | 실제 CodeQL 실행이 필요한 실험 항목이다 | v0.1 실제 도구 실행 첫 주(표본 50 스냅샷) |
| CodeQL diff-informed analysis를 Action 밖에서 재현하는 절차 | ⚠️ | 기능 존재와 PR 한정 조건은 확인했지만(§8.1) 공식 CLI 절차 문서를 찾지 못했다 | v0.3 E3t 설계 시 |
| CodeQL SARIF에서 `@problem.severity`가 실리는 속성 키, 규칙 메타데이터가 `tool.driver`와 `tool.extensions` 중 어디에 실리는지(코드는 둘 다 처리) | ✅ 해소(2026-11-30) | 2.27.6 실제 SARIF: 규칙은 `tool.driver.rules`에 결과가 있는 규칙만 실리고(`extensions`의 `rules`는 비어 있음), 속성 키는 `problem.severity`, `security-severity`, `precision`, `tags`(`external/cwe/cwe-094` 형식) | — |
| Semgrep `nosemgrep`로 억제된 결과가 SARIF에 남는가 | ⚠️ | CLI가 기본으로 `nosem`을 켠다는 것은 확인했다(`Scan_CLI.ml`의 `--enable-nosem`/`--disable-nosem`, 기본 켬 ✅). 억제 결과의 SARIF 표현은 실제 출력으로 확인해야 한다. v0.2 실행의 Semgrep 결과 7,558건에는 `suppressions`가 없었지만, 대상 코드에 `nosem` 주석도 없어서 확인이 되지 않았다(2026-11-30) | 억제 주석이 있는 대상으로 v0.3 |
| semgrep-rules 안 Pro 엔진 전용 규칙의 비율 | ⚠️ 부분(2026-11-30) | CE 실행 로그에 경고·오류가 없어 로그로는 식별되지 않았다. 대신 `interfile: true`를 선언한 규칙 파일 수를 셌다: 스냅샷 기준 python 1, javascript 15, typescript 0(CE는 파일 단위로만 실행). 규칙 단위 비율은 미측정 | v0.3 |
| CodeQL 번들만으로 고정 팩 버전을 오프라인에서 쓸 수 있는가 | ✅ 해소(2026-11-30) | `--network none` 컨테이너에서 `database analyze --no-download`가 `pack@version:path` 스위트로 성공(Python·JS/TS) | — |
| semgrep-rules 언어 디렉터리를 `--config`로 줄 때 비규칙 YAML로 오류가 나는가 | ✅ 해소(2026-11-30) | 스냅샷 `0f5a85ce`의 `python`, `javascript`, `typescript` 디렉터리를 1.187.0이 오류 없이 읽음(실행 알림 0건) | — |
| 2024-12 스냅샷과 Semgrep v1.100.0·CodeQL v2.20.0의 실제 호환 | ⚠️ | 릴리스 날짜는 확인(§4.3). 오류 없이 읽는지는 실행해야 안다 | v0.0 파일럿 |
| CVEfixes/MoreFixes **덤프** 스키마가 수집 코드와 같은가 | ⚠️ | 수집 코드의 컬럼은 확인(§4.5-5). 덤프(12.7 GB / 3.5 GB)는 아직 내려받지 않았다 | v0.0 ingest |
| Semgrep 규칙 결과 공개가 "내부 사업 목적"에 해당하는가 | ⚖️ | 법적 해석 | v0.0 Semgrep 문의 회신 |
| CodeQL "학술 연구" 범위와 자동 DB 생성 요건, 결과 공개 | ⚖️ | 법적 해석 | v0.0 GitHub 문의 회신 |
| 2024-12 스냅샷 규칙(LGPL-2.1 + Commons Clause)의 연구 사용 | ⚖️ | 법적 해석 | v0.0 문의와 함께 |
| Project KB의 YAML 파일에 겹친 두 라이선스 지정 | ⚖️(둘 다 허용적) | 법적 해석 | v0.3 Project KB 도입 전 |
| CC BY 4.0 파생 정답 데이터의 배포 방식 | ⚖️ | 법적 해석 | v0.2 첫 데이터 카드 공개 전 |

**사실 확인이 아니라 선정·조사가 남은 항목**(본문의 ⚠️ 표시와 대응): 체계적 문헌 조사(§1, §5.2 끝, v0.1 과제), CodeQL 태그와 쿼리 팩 버전 체계의 관계(§4.3, 첫 팩 고정 시), V⁻ 시점 라이선스 식별 도구(§4.4, v0.0), KLOC 측정 도구(§7.2, v0.2), 통계·표 처리 라이브러리 라이선스(§10.1, 도입 시 lock 시점), 결과 아카이브 DOI(§13 v1.0). 타인 저장소 code scanning API의 권한 요건(§11.1)은 정책상 쓰지 않으므로 확인하지 않는다.

### 14.6 보강 확인 기록 (2026-11-29)

| 항목 | 결과 | 1차 출처 | 상태 |
|---|---|---|---|
| CrossVul 라이선스 | CC BY 4.0, Zenodo 10.5281/zenodo.4734050(2021-05-03) | Zenodo REST API | ✅ |
| OSV 데이터 출처별 라이선스 | 출처별 표(CC BY 4.0, CC0 1.0, MIT, Apache-2.0, CC BY-SA 4.0 등) | `google/osv.dev` `docs/data.md` | ✅ |
| tree-sitter 계열 라이선스 | 엔진, `py-tree-sitter`, Python/JS/TS/Java/Go 문법 모두 MIT | GitHub REST API `license.spdx_id` | ✅ |
| CodeQL diff 분석 | `codeql-action` diff-informed analysis, 기능 플래그, PR 한정 | `src/diff-informed-analysis-utils.ts`(SHA `99576d59` 최종 변경) | ✅ |
| CodeQL 인라인 억제 | `lgtm[...]`, `codeql[...]` 주석을 alert-suppression 쿼리가 인식 | `github/codeql` `AlertSuppression.ql`, `AlertSuppression.qll`(main `117209c0`) | ✅ |
| CodeQL `@problem.severity` | 비보안 쿼리 심각도 메타데이터 `error`/`warning`/`recommendation` | `metadata-for-codeql-queries.rst` | ✅ |
| `primaryLocationLineHash` 계산 | 처음 100자(공백·탭 제외) 롤링 해시, 곱수 37, 중복 순번 | `codeql-action` `src/fingerprints.ts`(main `776237d4`) | ✅ |
| Semgrep SARIF 심각도 | CRITICAL·HIGH·ERROR → `error`, MEDIUM·WARNING → `warning`, LOW·INFO → `note` | `semgrep/semgrep` `Sarif_output.ml`(develop `c4dbe9ee`) | ✅ |
| Semgrep CLI `nosem` | 기본 켬, `--disable-nosem`로 끔 | `Scan_CLI.ml` | ✅ |
| Bandit SARIF | result `properties.issue_severity`, `issue_confidence` | `bandit/formatters/sarif.py`(main `2d5467c4`) | ✅ |
| gosec SARIF | rule `properties.tags[1]` = 심각도, `precision` = 신뢰도 | `report/sarif/formatter.go`(master `244f1f6f`) | ✅ |
| 시점 정합 엔진 후보 | Semgrep v1.100.0(2024-12-13T00:51Z), CodeQL CLI v2.20.0(2024-12-09) | GitHub releases | ✅ |
| CVEfixes·MoreFixes 수집 컬럼 | `author`, `committer`, `msg`, `diff`, `code_before`, `code_after`, 메서드 `code` 등 | `Code/collect_commits.py`(CVEfixes `9283b50b`, MoreFixes `7e78f1b4`), `Doc/DataDictionary.md` | ✅ |
| OWASP 정답 CSV | 형식, 행 수, 범주 수(§4.2) | 각 저장소의 `expectedresults-*.csv` | ✅ |
| OWASP 매칭 규칙 | CWE 일치 + 564←89, 328←327(CodeQL 등) | `BenchmarkScore.compare`(main `a52d37ee`) | ✅ |
| 규칙 테스트 경로 | Semgrep 같은 디렉터리 같은 이름, CodeQL `<lang>/ql/test/` | GitHub contents API(semgrep-rules `0f5a85ce`, codeql main) | ✅ |
| PrimeVul 게재처·저자 | Ding et al., ICSE 2025, DOI 10.1109/ICSE55347.2025.00038 | arXiv API 주석, Crossref | ✅ |
| Charoenwet et al. 표·그림 | Table 4(시나리오), Figure 3(도구별), 541 VCC(78%) | arXiv HTML 본문 | ✅ |
| Charoenwet et al. 데이터 | Zenodo 10.5281/zenodo.12653656, CC BY 4.0 | Zenodo REST API | ✅ |
| Sadowski et al. 10% | Tricorder 원문(§5.2) | Google Research PDF(43322.pdf) 텍스트 추출 | ✅ |
| NIST IR 8397 | §5.1 | NIST PDF 텍스트 추출 | ✅ |
| CWE 4.20 날짜 | 2026-04-30 | cwe.mitre.org 2026 뉴스 아카이브 | ✅ |
| 사전 등록 서비스 | OSF Registries로 결정 | 설계 결정 | — |
| 비용 단가 | GitHub Actions 러너, Claude API(§10.5) | 각 공식 가격 문서 | ✅ |
| Semgrep 기본값(구현 검토 반영) | `rewrite_rule_ids = true`, `version_check = true`. `--no-rewrite-rule-ids`, `--disable-version-check`(env `SEMGREP_ENABLE_VERSION_CHECK`) 존재 | `src/osemgrep/cli_scan/Scan_CLI.ml` | ✅ |
| CodeQL query specifier | `scope/name@range:path` | GitHub Docs "About CodeQL packs", "Specifying command options in a CodeQL configuration file" | ✅ |
| CodeQL 번들과 팩 버전 | `codeql-bundle-v2.27.6` 자산(플랫폼별 번들 + 체크섬). 태그 `codeql-cli/v2.27.6`의 python-queries 1.9.2, javascript-queries 2.5.2 | GitHub releases API, `*/ql/src/qlpack.yml` | ✅ |
| semgrep-rules 언어 디렉터리 | `python`, `javascript`, `typescript`가 `a5ad1714`와 `0f5a85ce` 둘 다에 있음 | GitHub contents API | ✅ |
| GitHub식 옛 SPDX ID | `GPL-2.0`, `GPL-3.0`, `LGPL-2.1`, `LGPL-3.0`, `AGPL-3.0`(+ 일부 `+` 형식)은 SPDX 3.29.0에서 deprecated이면서 OSI 승인 | SPDX `licenses.json` v3.29.0 | ✅ |
| V⁻ 라이선스 문구 서명 | 허용 목록 15개 계열이 SPDX 3.29.0 원문(text/*.txt)마다 정확히 하나로 판별됨 | SPDX license-list-data v3.29.0 `text/` | ✅ |
| CWE 이용 약관 원문 | 저작권 표기 "Copyright © 2006–2026, The MITRE Corporation."와 라이선스 문단 | cwe.mitre.org/about/termsofuse.html | ✅ |

PDF 텍스트 추출은 작업용 임시 환경에서 `pypdf`로 했다. 이 저장소의 의존성은 아니다.

### 14.7 v0.2 실행 확인 기록 (2026-11-30)

실제 실행이나 고정 커밋의 원문으로 확인한 것이다.

| 항목 | 결과 | 방법 |
|---|---|---|
| GHSA 데이터 라이선스 | ✅ CC BY 4.0 | 고정 커밋 `322bd4662613dad4cbccd2c18253723f32847d5d`의 `LICENSE.md` 원문(Attribution 4.0 International) |
| GHSA 수정 커밋 표기 | ✅ `WEB` 참조 | 2023년 검토 권고 3,376건의 참조 유형이 `WEB` 11,921, `ADVISORY` 3,244, `PACKAGE` 2,979뿐(`FIX` 없음) |
| CVEfixes 내려받기 속도 | ✅ 약 0.3 MB/s | Zenodo 파일 URL을 20초 내려받아 6,039,072 B(301,846 B/s). 12.7 GB면 약 12시간 |
| Semgrep 1.187.0 이미지 | ✅ arm64 포함 | `semgrep/semgrep:1.187.0` 매니페스트 목록(amd64, arm64), digest `sha256:0c8dfa7a…` |
| CodeQL 2.27.6 번들 | ✅ | `codeql-bundle-linux-arm64.tar.gz` sha256 `b582b902…`, `osx64` `991a83be…`가 릴리스의 `.checksum.txt`와 일치. 번들 안 팩 `codeql/python-queries` 1.9.2, `codeql/javascript-queries` 2.5.2 |
| CodeQL TypeScript 추출의 Node.js 요구 | ✅ | Python 이미지에서 "Could not start Node.js. It is required for TypeScript extraction." |
| CodeQL은 대상 언어가 없는 트리에서 실패 | ✅ | "CodeQL detected code written in Python and GitHub Actions, but not any written in JavaScript/TypeScript" |
| Semgrep의 바깥 저장소 무시 규칙 적용 | ✅ | 같은 스냅샷이 git 밖에서 62개 파일·103건, 이 저장소의 gitignore된 `work/` 안에서 0개 파일, `--no-git-ignore`로 48개 파일·21건. `--project-root`는 `--experimental` 필요(1.187.0 도움말) |
| semgrep-rules 스냅샷 규칙 생성일 | ✅ 1,918개 규칙 | `--follow` 결과와 단일 이력 순회(`-M`)가 143개에서 다름 |
| BenchmarkPython 정답 CSV | ✅ | 1,230행, 범주 14개(cmdi 20, codeinj 53, deserialization 54, hash 151, ldapi 29, pathtraver 168, redirect 34, securecookie 39, sqli 16, trustbound 37, weakrand 326, xpathi 186, xss 89, xxe 28) |

## 15. 열린 질문

1. Semgrep과 GitHub의 회신 결과에 따라 공개 범위를 어떻게 정할 것인가? 최악의 경우(§4.5-2(d)) CodeQL 단독 결과의 연구 가치를 공개할 만큼으로 볼 것인가?
2. 기본 매칭 기준 (func, family)가 적절한가? dev 세트 사람 판정과 비교해 v0.1 사전 등록 전에 확정한다.
3. 정책 효용의 λ 범위를 어떻게 정당화할 것인가? Tricorder의 10%(✅ 원문)는 오탐 운영 기준이라 λ를 직접 주지 않는다. 차단 1회의 비용과 미탐 1건의 비용을 비교한 공개 자료가 있는가?
4. PR 재생 표본에서 "PR"을 머지 커밋으로 근사하는 것이 충분한가, GitHub API로 실제 PR의 base/head를 가져와야 하는가(API 비용)?
5. 독립 판정자를 어떻게 확보할 것인가(학생 연구자, 공개 모집)? 확보하지 못하면 P̂와 FBR는 v1.0까지 "예비"로 남는다.
6. VCC 정답 소스(H5)를 무엇으로 할 것인가? SZZ 계열 자동 추정의 정확도를 어느 수준까지 요구할 것인가?
7. v1.0 이후 LLM 탐지기를 넣을 경우, 봉인한 시간 홀드아웃(§6.1-6)의 크기가 충분한가?
