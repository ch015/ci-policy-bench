# ci-policy-bench

> **상태: v0.2.** 실제 공개 CVE 수정 커밋(GitHub Advisory Database)과 고정 버전 Semgrep CE·CodeQL CLI로 세 실험(E1 탐지, E2 OWASP Benchmark, E3 PR 재생)을 **처음으로 끝까지 실행했습니다.** 다만 표본이 작고(E1은 CVE 14건), 사전 등록과 사람 판정은 아직 없어 **가설을 판정할 수 있는 결과는 아닙니다.** 판정이 필요한 지표(FBR, 정밀도)는 계산하지 않았습니다. 설계는 [DESIGN.md](DESIGN.md), 구현 현황은 [DESIGN.md §9.5](DESIGN.md#95-v02-구현-현황-2026-11-30)(v0.2)와 [§9.4](DESIGN.md#94-v01-구현-현황-2026-11-29)(v0.1)를 참조하세요.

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
| `grep:all` | 7 | 0 / 0 | 85.7% [42.1%, 99.6%] CP | 71.4% [29.0%, 96.3%] CP | 14.3% [0.4%, 57.9%] CP | ... | 0.0% [0.0%, 41.0%] CP | 23.0% | ...
| `syn-pattern:all` | 7 | 0 / 0 | 100.0% [59.0%, 100.0%] CP | 71.4% [29.0%, 96.3%] CP | 28.6% [3.7%, 71.0%] CP | ... | 57.1% [18.4%, 90.1%] CP | 34.4% | ...
```

**샘플은 합성입니다.** 저장소, `SYN-` 식별자, 두 도구(`syn-pattern`, `syn-flow`)의 SARIF는 모두 이 프로젝트가 만든 가짜이고, 실제 도구나 프로젝트에 대해 아무것도 말하지 않습니다. grep 기준선(B2)만 샘플 코드에 실제로 실행됩니다. 샘플에는 잔존 경고, 파일 이름 변경, 순수 삽입 수정, 시간 홀드아웃, 미러, 비OSI 라이선스, SAST 비적용 CWE, 규칙 테스트 누수 같은 경계 사례를 일부러 넣었습니다. 샘플은 CVE 7건, 프로젝트 3개라 가설 판정은 판정 전 조건(분모 30, 군집 10 이상)에 걸려 모두 `inconclusive`입니다. 프로젝트가 10개 미만이라 표의 구간은 군집을 무시한 Clopper-Pearson 구간(`CP`)으로 표시됩니다. 보고서 머리에는 실행한 코드의 커밋과 소스 해시가 찍히고, 커밋하지 않은 변경이 있으면 "공개용 실행 아님"으로 표시됩니다.

## v0.2 첫 실제 결과 (2026-11-30, 표본)

**읽는 법**: 아래 수치는 실제 데이터와 실제 도구로 얻었지만, 방법이 끝까지 돈다는 것을 보여 주는 첫 표본 결과입니다. 표본이 작아 구간이 넓고, 사전 등록 전이며, 정답(G1)과 경고(G3)의 사람 검증이 없습니다. 도구나 정책의 우열에 대한 결론으로 쓰지 마세요. Semgrep 수치는 모두 **2024-12-13에 동결된 규칙 스냅샷**(`0f5a85ce`, LGPL-2.1 + Commons Clause)에 대한 것이고 현행 규칙과 다릅니다(DESIGN §4.5-2).

**도구**: Semgrep CE 1.187.0, CodeQL CLI 2.27.6(번들, `python-queries` 1.9.2, `javascript-queries` 2.5.2), grep 기준선(B2). E2는 `--network none` 컨테이너에서, E1·E3은 같은 고정 버전을 호스트에서 실행했습니다(`CPB_NO_CONTAINER=1`). 컨테이너 VM이 다른 작업과 공유되어 30분 상한을 넘었고, 한때 데몬이 응답하지 않았기 때문입니다(DESIGN §9.5).

### E2: OWASP Benchmark for Python (합성 정답, RQ2)

`BenchmarkPython@f1291485`, 테스트 케이스 1,230개(실제 취약 452), 범주 14개. Score = 100 × 범주 평균 J(J = TPR − FPR). 점추정만 냅니다.

| 정책 | 테스트 케이스 안 경고 | 평균 TPR | 평균 FPR | Score |
|---|---|---|---|---|
| `grep:all` | 134 | 11.0% | 9.5% | 1.5 |
| `semgrep:all` | 3,507 | 35.9% | 25.9% | 10.0 |
| `semgrep:high` | 2,908 | 28.8% | 16.8% | 12.0 |
| `codeql:default` | 319 | 32.2% | 19.0% | 13.2 |
| `codeql:security-extended` | 319 | 32.2% | 19.0% | 13.2 |
| `codeql:security-extended:high` | 271 | 26.7% | 15.3% | 11.4 |
| `semgrep+codeql-ext` | 3,826 | 53.1% | 39.6% | 13.5 |

공식 BenchmarkUtils 스코어카드와의 교차 검증은 하지 않았습니다(DESIGN §6.2의 요구, 미실행).

### E1: 실제 CVE 수정 커밋 (RQ1, RQ2b)

GitHub Advisory Database(`322bd466`)의 2022~2025 검토 권고 중 PyPI·npm, CVE 별칭, 수정 커밋 참조 1개, SAST 적용 CWE 조건을 통과한 839건에서 생태계별 40건을 뽑았고(시드 20261130, 프로젝트당 1건), 필터(OSI 라이선스 14, 크기 300 MB 초과 14, 미러·비유지 9, 머지 커밋 8, V⁻ 라이선스 미확인 4, 커밋 없음 2)를 지나 29건이 남았습니다. 30분 상한 때문에 그중 시드 고정 **14건**(Python 6, JS/TS 8, 프로젝트 14개)만 실행했습니다. 기준 매칭 (func, family), 95% 프로젝트 클러스터 부트스트랩 CI.

| 정책 | Recall_loc | Recall_fix | RAR | Recall_fix^pre | 우연 수준(B1) |
|---|---|---|---|---|---|
| `grep:all` | 7.1% [0.0, 21.4] | 7.1% [0.0, 21.4] | 0.0% | 측정 불가(하한 0.0, 상한 7.1) | 6.0% |
| `semgrep:all` | 35.7% [7.1, 64.3] | 21.4% [0.0, 42.9] | 14.3% [0.0, 35.7] | 21.4% [0.0, 42.9] | 14.8% |
| `semgrep:high` | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% |
| `codeql:default` | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% |
| `codeql:security-extended` | 7.1% [0.0, 21.4] | 7.1% [0.0, 21.4] | 0.0% | 측정 불가(하한 0.0, 상한 7.1) | 1.4% |
| `semgrep+codeql-ext` | 42.9% [14.3, 71.4] | 28.6% [7.1, 57.1] | 14.3% [0.0, 35.7] | 측정 불가(하한 21.4, 상한 28.6) | 15.8% |

- 탐지는 CVE 14건 중 최대 6건(Recall_loc)입니다. `semgrep:high`가 0인 것은 이 스냅샷에서 매칭된 Semgrep 경고가 모두 `WARNING`(공통 등급 medium)이기 때문입니다.
- H2와 H4는 판정 전 조건(분모 30, 군집 10)에 걸려 모두 `inconclusive`입니다.
- 함수 경계가 없는 JS/TS 9건은 func 기준이 line 기준으로 대체되었습니다(`func_fallback`).
- 도구 실패 0건(196회 실행 중 비적용 78회).
- **도구 비결정성**: Semgrep 기본값(규칙당 파일 5초 시간 제한)으로는 같은 커밋을 두 번 돌렸을 때 Semgrep 경고 473건이 달랐습니다(부하가 큰 공유 기기, 큰 축소 파일). v0.2는 규칙별 시간 제한을 끄고(`--timeout 0`) 다시 실행했고, 위 표는 그 결과입니다. **시간 제한을 꺼도 Semgrep CE 1.187.0은 완전히 결정적이지 않았습니다.** 새 clone에서 같은 E1을 다시 돌리니 경고 약 6,100건 중 Semgrep JS 13건이 달랐고(`detect-non-literal-regexp` 등 taint 규칙), 위 표의 값은 같았지만 민감도 표의 `semgrep:all` file/any 칸이 21.4%와 28.6%로 갈렸습니다. 같은 스냅샷을 연달아 돌려도 결과 수가 349·351·351(`-j 1`이면 373·373·367)로 바뀌었고, 원인을 알려 주는 공개 옵션이나 로그는 찾지 못했습니다. CodeQL과 grep 결과는 실행마다 같았습니다.

### E3: PR 재생 파일럿 (RQ3)

저장소 4개(Python: GitPython, guarddog는 머지 커밋 기준, JS/TS: hono, ipx는 squash라 first-parent 커밋 기준)에서 2025-01-01~2025-06-30 착지 지점을 저장소당 5개씩 시드로 뽑아 **PR 20개**를 base·head에서 스캔했습니다. 마찰 표본 설계(§4.4: Scorecard 층화 30~50개 저장소)가 아니라 방법 점검용 파일럿입니다. 신규 경고는 같은 도구·규칙의 base 경고가 줄 대응으로 옮겨 온 자리에 없을 때만 셉니다.

**결과: 7개 정책 모두 신규 경고 0, PR Block Rate 0%.** 20개 PR 중 대상 언어 파일을 바꾼 PR이 6개(각 1~2개 파일)뿐이고, base와 head의 도구별 경고 수가 모든 PR에서 같았습니다. 이 표본으로는 정책 간 마찰 차이를 볼 수 없습니다.

- 처음에는 `semgrep:all`이 PR당 신규 경고 5.9~9.2건, Block Rate 25%로 나왔습니다. 이것은 Semgrep의 규칙별 시간 제한 때문에 base와 head의 결과가 달라진 **잡음**이었고(위 E1의 비결정성), 시간 제한을 끈 뒤 0이 되었습니다.
- **FBR, FB/100, Block Precision은 계산하지 않았습니다.** 차단 경고가 정당한지는 사람이 판정해야 하고(DESIGN §6.3), 판정은 0건입니다. 이번 표본은 차단 경고도 0건이라 판정할 대상이 없습니다.
- 억제 주석(`nosemgrep`, `# nosec`, `codeql[...]`/`lgtm[...]`)은 네 저장소의 고정 head에서 모두 0개였습니다.

### 실행 시간과 전체 추정

| 실행 | 범위 | 벽시계 | 도구 시간 합 |
|---|---|---|---|
| E2 OWASP (컨테이너, 새 clone) | 스냅샷 1개, Python 도구 3개 | 72 s | Semgrep 33 s, CodeQL DB 생성+default 26 s, extended 6 s |
| E1 (호스트, 작업자 3) | CVE 14건 = 스냅샷 28개 | 1,552 s(26분, 부하 평균 45~85의 공유 기기) | 4,449 s(CVE당 약 320 s, Semgrep JS 3,643 s) |
| E3 (호스트, 작업자 3) | PR 20개 = 스냅샷 40개 | 1,208 s(20분, 부하 평균 약 100) | 3,839 s(스냅샷당 약 96 s) |

구현 검토 반영 후(HEAD `62f70b9`) 새 clone에서 다시 돌린 시간은 E2 73 s, E1 983 s(도구 2,821 s), E3 1,056 s(도구 3,288 s, 이 중 19건은 같은 실행 안에서 다른 PR의 head와 같은 커밋이라 캐시 재사용)였고, 수치는 위 표와 같았습니다(E1은 Semgrep 비결정성으로 민감도 표 한 칸만 다름). 모든 실행이 30분 상한 안에서 끝났습니다. 같은 E1을 기본 시간 제한으로 부하가 낮을 때 돌렸을 때는 901 s(도구 시간 2,597 s)였습니다. 시간 제한을 끄면 큰 축소 JS 파일에서 Semgrep이 오래 걸립니다.

**전체 추정**(이 기기 기준): 이번 표본의 탈락률(80건 → 29건, 36%)을 적용하면 E1 적격 839건에서 약 300건이 남습니다. 300건 × 185~320 s ≈ 15~27시간(도구 시간), 작업자 3개로 약 **5~9시간**, 클론 약 17 GB(이번 49개 저장소 2.7 GB 기준)입니다. 설계의 E1 목표 1,500건이면 25~45시간, E3 설계 규모(스냅샷 12,000개 × 약 96 s)는 약 320시간(작업자 3개로 약 4.5일)입니다. 30분 상한 안에서는 실행 캐시로 나눠 이어 실행합니다.

## v0.2 실제 실행 (실제 데이터, 실제 도구)

위 결과를 낸 순서입니다. 네트워크가 필요한 단계는 `fetch`와 `meta`뿐이고, 도구는 기본으로 컨테이너에서 `--network none`으로 돕니다(v0.2 결과의 E1·E3은 호스트 실행, 아래 "호스트 실행").

```bash
# 0) 컨테이너 런타임(기본은 PATH의 docker와 기본 소켓). 예: Rancher Desktop
export CPB_DOCKER=~/.rd/bin/docker CPB_DOCKER_HOST=unix://$HOME/.rd/docker.sock
docker pull semgrep/semgrep@sha256:0c8dfa7aa1ca8c50233ec9110e8cd88d139dedd603d56507493f74c6f4b3e062
docker pull python@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64
docker pull node@sha256:be979e5523c76fa4d5ca4ebd3099078f220aa47ec39c48ad5b5df9314debd6eb

# 1) 고정 소스: 권고 DB(CC BY 4.0), 2024-12 규칙 스냅샷, OWASP BenchmarkPython(GPL, 재배포 안 함), CWE 4.21
uv run cpb fetch ghsa --spec specs/datasets/ghsa.yaml --dest data/ghsa
uv run cpb fetch git  --spec specs/sources/semgrep-rules-2024-12.yaml --dest data/rules/semgrep-rules
uv run cpb fetch git  --spec specs/sources/owasp-benchmark-python.yaml --dest data/owasp/BenchmarkPython
uv run cpb fetch dataset --spec specs/datasets/cwe-4.21.yaml --dest data/cwe
# 2) CodeQL 번들: GitHub CodeQL Terms and Conditions를 읽고 동의하는 경우에만. sha256 확인 후 압축을 풉니다
uv run cpb fetch codeql --spec specs/tools/codeql-bundle-2.27.6.yaml --platform linux-arm64 \
    --dest data/codeql --accept-codeql-terms        # 컨테이너 VM이 x86_64면 linux64

# 3) E1 데이터: ingest → 메타데이터만으로 표본 → 저장소 메타데이터(GitHub API) → 클론
uv run cpb ingest ghsa --root data/ghsa --years 2022,2023,2024,2025 --out data/v02/ghsa.jsonl
uv run cpb sample --dataset data/v02/ghsa.jsonl --out data/v02/sample.jsonl --per-group 40 --seed 20261130
GITHUB_TOKEN=... uv run cpb meta repos --dataset data/v02/sample.jsonl --out data/v02/repos.yaml
uv run cpb fetch repos --dataset data/v02/sample.jsonl --meta data/v02/repos.yaml \
    --max-repo-kb 300000 --full --dest data/repos

# 4) 세 실험. 30분 상한에 걸려 멈춰도 다시 실행하면 실행 캐시(work/v0.2-cache)에서 이어 갑니다
uv run cpb run experiments/v0.2-owasp.yaml     # E2: OWASP Benchmark Python, Youden J
uv run cpb run experiments/v0.2-recall.yaml    # E1: Recall_fix, RAR, Recall_fix^pre
uv run cpb run experiments/v0.2-replay.yaml    # E3: PR 재생 마찰 (판정 레이블 없이)
```

- **호스트 실행(대체 경로)**: 같은 고정 버전을 호스트에 설치하고 `CPB_NO_CONTAINER=1`로 실행합니다. Semgrep은 `pip install semgrep==1.187.0`, CodeQL은 호스트용 번들(`--platform osx64` 등)의 `codeql`을 `PATH`에 둡니다. JS/TS 추출에는 `node`가 필요합니다. 네트워크 격리는 없습니다. 실행 매니페스트의 도구 지문에 컨테이너 항목이 없으면 호스트 실행입니다.
- **결정론의 범위**: 채점(`cpb score`)은 같은 실행 디렉터리에서 바이트 단위로 같은 `scores.json`·`benchmark.json`·`friction.json`과 보고서를 냅니다. 도구 실행은 다릅니다. CodeQL과 grep은 실행마다 같았지만 Semgrep CE는 위처럼 소수의 경고가 바뀔 수 있습니다. 2026-11-30 새 clone 검증에서 E2와 E3은 바이트 단위로 같았고, E1은 Semgrep JS 경고 13건이 달랐습니다. 실행 캐시(`work/v0.2-cache`)를 그대로 쓰면 같은 SARIF를 재사용하므로 결과가 같습니다.
- 판정(사람)은 [docs/triage-guide.md](docs/triage-guide.md)의 도구와 양식으로 합니다. 이 저장소에는 판정 결과가 없습니다.

## v0.2에서 되는 것과 안 되는 것

"된다"는 실제 데이터·실제 도구로 끝까지 한 번 실행해 결과를 얻은 것만 적었습니다.

| 된다 | 아직 안 된다(이유) |
|---|---|
| E1: GHSA 수정 커밋 표본 → 필터 → V⁻·V⁺ 스캔 → Recall_loc / Recall_fix / RAR / Recall_fix^pre / 우연 수준(CVE 14건) | 설계 규모(1,500건). 이 기기에서 추정 5~26시간이고 30분 상한이 있어 표본만 실행. CVEfixes는 12.7 GB가 약 0.3 MB/s로 내려와(약 12시간) 쓰지 않았다 |
| E2: OWASP Benchmark Python 7개 정책 Youden J, 범주별 TPR·FPR | BenchmarkUtils와 교차 검증, OWASP Java(v0.3) |
| E3: PR 재생 → 신규 경고(줄 대응), Alerts per PR, PR Block Rate(CI), 억제 주석 밀도, 도구 시간 | FBR, FB/100, Block Precision, P̂, eFPR: **사람 판정 레이블이 없어 계산하지 않았다** |
| Semgrep CE·CodeQL을 `--network none` 컨테이너에서 실행(E2), 같은 버전 호스트 실행(E1·E3) | E1·E3의 컨테이너 실행: 공유 VM 경합으로 30분을 넘었고 데몬이 25분간 멈췄다 |
| CodeQL 번들만으로 오프라인 분석(`--no-download`), default·security-extended DB 공유 | 스위트 사후 필터 동등성(§8.1), CI Overhead의 정책별 실제 구성 측정(E3t) |
| 저장소 메타데이터 자동 수집(GitHub API), 실행 캐시, 병렬 실행 | MoreFixes·Project KB, Opengrep·Bandit·gosec 실제 실행 |
| 맹검 판정 도구(층화 표본, 도구를 드러내지 않는 양식, 가져오기, κ·PABAK·AC1, FBR 다중 대치·Rubin 구간·NB 변형·퇴화 판정). 판정 0건이라 단위 테스트로만 확인 | **판정 자체**(G1 검증, G3 경고 판정, 2인 일치도): 사람이 해야 하는 일이라 대신하지 않았다. 판정 풀에 E1 V⁺ 잔존 경고 넣기(실제 코드 P̂·eFPR) |
| v0.1의 모든 기능과 오프라인 합성 샘플 | 사전 등록, H1(셀 12개 필요), H3, H5 |

**LLM**: 이 프로젝트는 정답 구성, 판정, 매칭, 보고서 어디에도 LLM을 쓰지 않습니다. 따라서 **실제 모델 결과는 없습니다.**

## 대상 (계획)

- **도구**: Semgrep CE / Opengrep 엔진, CodeQL CLI(표준 쿼리 스위트), Bandit, gosec, 단순 grep 기준선
- **Semgrep 계열 규칙**: Semgrep의 결과 공개 허가 여부에 따라 현행 `semgrep-rules` 또는 라이선스 변경 직전 스냅샷(2024-12-13, LGPL-2.1 + Commons Clause). `opengrep-rules`는 같은 시점에서 갈라진 뒤 archived된 사본입니다
- **언어**: v0.1 Python, JavaScript/TypeScript → v0.3 Java → v0.4 Go
- **정답 데이터**: GitHub Advisory Database(v0.2 실제 실행), CVEfixes, MoreFixes, SAP Project KB, OWASP Benchmark(Java/Python)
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
- CVEfixes: 코드 MIT, 데이터 CC BY 4.0. MoreFixes: MIT / Apache-2.0 / CC BY 4.0 혼합 고지. SAP Project KB: Apache-2.0 + CC0-1.0. GitHub Advisory Database: CC BY 4.0(v0.2 결과의 CVE·커밋 목록과 집계는 이 데이터에서 파생, 출처와 변경 사항은 [NOTICE](NOTICE))
- CWE: MITRE CWE Terms of Use (사본에 저작권 표시와 약관 재현)

자세한 내용과 확인 상태는 [DESIGN.md §4](DESIGN.md#4-데이터셋-도구-대상과-라이선스)와 [§14 사실 확인 로그](DESIGN.md#14-사실-확인-로그)를 참조하세요. 이 문서는 법률 자문이 아닙니다.

## 로드맵

| 버전 | 내용 |
|---|---|
| v0.0 | 규모 산정(필터 후 표본 수, 스냅샷당 비용), 예산 상한, Semgrep·GitHub 사용 문의, 시간 홀드아웃 봉인 |
| v0.1 | CVEfixes 기반 RQ1 파일럿(Python, JS/TS), Semgrep/CodeQL/Bandit/grep 기준선, 잔존 판정과 우연 수준, 규칙 선행 재현율, 사전 등록, 재현 파이프라인. 파이프라인과 합성 샘플 완료. 사전 등록 미완 |
| v0.2 (현재) | 오탐: OWASP Benchmark(H1 Python), 수정 후 잔존 경고, 맹검 판정 표본, Opengrep 엔진. **실제 데이터·실제 도구 첫 실행(E1 14건, E2, E3 파일럿)과 판정 도구 완료.** 판정, H1, Opengrep, BenchmarkUtils 교차 검증 미완 |
| v0.3 | 마찰: PR 재생, CI Overhead(정책별 실제 구성), 억제 주석 채굴, Java(H1 Java) |
| v0.4 | 정책 공간 전체와 파레토 분석, diff 스캔 마찰, Go, 판정자 간 일치도 |
| v0.5 | 층별 일반화, 미탐 원인 분석 |
| v0.6~0.9 | 외부 도구 어댑터, 보고서 도구, 지표 동결 |
| v1.0 | `ci-policy-bench-1.0` 사양 동결, 기준 결과와 기술 보고서 공개 |

## 기여

지표 정의, 정답 구성, 선행 연구 제보를 환영합니다. [CONTRIBUTING.md](CONTRIBUTING.md)를 참고하세요. 기여물은 공개 자료와 일반 지식에만 기반해야 하며, 소속 조직의 비공개 정책이나 코드를 포함하면 안 됩니다.

## 라이선스

[MIT](LICENSE) © 2026 CH015
