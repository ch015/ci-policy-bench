# v0.2 결과와 실행 방법 (기록)

> v0.2(2026-11-30)의 README 절을 옮겨 둔 기록입니다. 최신 결과는 [README](../README.md)의 v0.3 절에 있습니다. 링크는 저장소 루트 기준으로 고쳤습니다.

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

> **v0.3 실측(나중에 덧붙임)**: 위 추정은 맞지 않았습니다. v0.3 E1은 299건을 골랐고, 도구가 늘어(Opengrep, Bandit, Semgrep·Opengrep 3회 실행) 작업자 3개로 133건에 약 8시간 10분이 걸렸습니다. 그 시점에 중지했고 집계한 결과는 없습니다(README "E1").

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
- 판정(사람)은 [docs/triage-guide.md](triage-guide.md)의 도구와 양식으로 합니다. 이 저장소에는 판정 결과가 없습니다.
