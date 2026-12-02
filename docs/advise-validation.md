# `cpb advise` 실사용 검증 (공개 저장소 4개, 커밋 고정)

공개 오픈소스 저장소 4개(Python, JavaScript, Go, Java)의 로컬 clone에서 `cpb advise`를 끝까지 실행한 기록입니다. 대상 프로젝트에는 PR이나 이슈를 만들지 않았습니다. 모든 실행은 이 기기(macOS arm64, 12코어, 다른 작업과 공유)의 호스트에서 했습니다. **GitHub Actions 등 원격 CI, 실제 계정, 원격 환경에서는 검증하지 않았습니다.**

## 무엇을, 어떻게 실행했나

- **도구**: `cpb setup --with semgrep,gosec,jdk`로 설치한 Opengrep 2.1.0, Bandit 1.9.4, Semgrep CE 1.187.0, gosec 2.30.0(+ Go 1.27.4), Temurin JDK 21.0.13.1. 그리고 CodeQL CLI 2.27.6(이미 약관에 동의해 내려받아 둔 번들, PATH로 사용). 규칙은 semgrep-rules `0f5a85ce`(2024-12-13 스냅샷)입니다.
- **스캔**: 2026-12-02 21:07–22:14(KST). 각 저장소의 최근 PR 20개를 고정 커밋에서 재생했습니다. 그때의 v0.3 작업 코드(커밋 `27f6d87`~`e22b9bb`)로 실행했고, Bandit은 아직 SARIF 포매터를 쓰던 때입니다(JSON 포매터로 바꾼 `777a93f` 전). 100 PR 처리량 측정만 `777a93f` 뒤에 실행했습니다.
- **재채점**: 2026-12-03, 최종 코드와 패키지의 벤치마크 요약(E2 Python·Java만, E1 없음)으로 `--rescore`를 실행했습니다. 스캔은 다시 하지 않았고, 측정값(차단 PR, 신규 경고, 시간)은 스캔 때 값 그대로입니다. 바뀐 것은 벤치마크 열, 추천, `configs/`입니다. 이 재채점에서 합집합 정책(`semgrep+codeql-ext`)이 추천되면 `configs/` 작성이 `KeyError`로 실패하는 버그를 찾아 고쳤습니다(회귀 테스트 `test_configs_for_union_policies`).

```bash
# clone (전체 이력) 후, 저장소마다
cpb advise --repo validation/flask   --branch 49943b5a94413a530761350f04e896f76e8d620e --prs 20 --tools semgrep,opengrep,bandit,codeql --out out-flask
cpb advise --repo validation/express --branch 43fca52d28a422c8be48fd489cbd4f2d6152bab6 --prs 20 --tools semgrep,opengrep,codeql --out out-express
cpb advise --repo validation/chi     --branch c64ed7d6635f33a8b2feaff7dcfa55677023ac7d --prs 20 --tools semgrep,opengrep,gosec,codeql --out out-chi
cpb advise --repo validation/gson    --branch ed271aa1fd9948f24e0b68f0db2cf9ed7fa52400 --prs 20 --tools semgrep,opengrep,codeql --out out-gson
# 스캔 범위 동등성 확인, 처리량 측정
cpb advise --repo validation/flask --branch 49943b5a… --prs 20  --tools semgrep,opengrep,bandit --scope full --out out-flask-full
cpb advise --repo validation/flask --branch 49943b5a… --prs 100 --tools opengrep,bandit --out out-flask-100
# 최종 코드·벤치마크 요약으로 재채점(스캔 없음)
cpb advise --rescore out-flask --out final-flask      # express, chi, gson, flask-100도 같게
```

(실제 실행은 `--home <CPB_HOME>`을 지정했고, 경로는 이 기기의 임시 디렉터리입니다.)

| 실행 | 종료 코드 | 실제 소요(`time -p`) |
|---|---|---|
| flask 20 PR | 0 | 1106.8 s |
| express 20 PR | 0 | 621.3 s |
| chi 20 PR (첫 실행) | 4: CodeQL Go가 `build-mode none` 미지원 → autobuild로 고친 뒤 재실행 | 179.0 s |
| chi 20 PR (재실행) | 0 | 307.9 s |
| gson 20 PR (첫 실행) | 4: JDK가 없어 CodeQL Java 추출 실패 → `cpb setup --with jdk` 추가 후 재실행 | 180.2 s |
| gson 20 PR (재실행) | 0 | 611.5 s |
| flask `--scope full` | 0 | 280.9 s |
| flask 100 PR (opengrep, bandit) | 0 | 144.6 s |
| 재채점 5건 | 0 (flask는 버그 수정 후) | 각 1–2 s |

## 결과 요약

| 저장소 | 언어 | 커밋 | 재생한 PR | 차단 정책 | 보고 전용 | 소요 |
|---|---|---|---|---|---|---|
| [pallets/flask](https://github.com/pallets/flask) (BSD-3-Clause) | python | `49943b5a9441` | 20 merge (14 changed code) | `semgrep+codeql-ext` | — | 1107 s |
| [expressjs/express](https://github.com/expressjs/express) (MIT) | javascript | `43fca52d28a4` | 20 first-parent (7 changed code) | `opengrep:all` | — | 621 s |
| [go-chi/chi](https://github.com/go-chi/chi) (MIT) | go | `c64ed7d6635f` | 20 first-parent (18 changed code) | `opengrep:all` | — | 308 s |
| [google/gson](https://github.com/google/gson) (Apache-2.0) | java | `ed271aa1fd99` | 20 first-parent (18 changed code) | `codeql:security-extended` | — | 611 s |

**읽는 법**
- 네 저장소 모두 최근 20 PR에서 Semgrep·Opengrep·CodeQL·gosec 정책은 한 번도 막지 않았습니다(0/20, 95% 상한 17%). 막은 것은 flask의 Bandit 전체 규칙(과 이를 포함한 합집합)뿐이고, 원인은 모두 `B101`(assert 사용) 12건입니다.
- 차단 정책은 "한도(차단 10%) 안에서 벤치마크 탐지력이 가장 높은 것"입니다. 벤치마크 요약에 E1이 없어서 Python·Java는 **E2 OWASP Benchmark 점수(합성 테스트 케이스)**로, JavaScript·Go는 벤치마크 값이 없어 **차단 비율, 그다음 스캔 시간**으로 골랐습니다. 그래서 express·chi의 `opengrep:all`은 "탐지력이 높다"는 근거가 아니라 "안 막고 가장 빠르다"는 뜻입니다.
- 보고 전용 추천은 없습니다. 한도 밖에서 차단 정책보다 탐지력이 높은 정책이 없었기 때문입니다.
- 차단이 정당했는지(오탐 여부)는 판정하지 않았습니다.

## 실제 출력 일부

flask(`final-flask/advise.md` 첫 부분):

```
Limits: block at most 10% of PRs; preference: detection.
**Block PRs with `semgrep+codeql-ext`.** On the last 20 PRs it would have blocked 0% (0/20; 95% CI 0%–17%); benchmark detection for your languages: no E1 data; E2 OWASP Benchmark score python 13.5.
No E1 recall (real CVE fixes) is available for these languages or policies, so candidates within the limits are ranked by the E2 OWASP Benchmark score (synthetic test cases), then block rate, then scan time.
```

gson:

```
Limits: block at most 10% of PRs; preference: detection.
**Block PRs with `codeql:security-extended`.** On the last 20 PRs it would have blocked 0% (0/20; 95% CI 0%–17%); benchmark detection for your languages: no E1 data; E2 OWASP Benchmark score java 62.0.
```

flask에 대해 생성된 `configs/github-actions.yml`의 차단 job(일부):

```yaml
  block-semgrep-codeql-ext:
    runs-on: ubuntu-latest
    permissions: {contents: read}
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1  # v7.0.1
        with: {fetch-depth: 0}
      - name: "Fetch the pinned semgrep-rules snapshot (2024-12-13, LGPL-2.1 + Commons Clause)"
        run: |
          git clone -q --filter=blob:none --no-checkout https://github.com/semgrep/semgrep-rules /tmp/semgrep-rules
          git -C /tmp/semgrep-rules sparse-checkout set python
          git -C /tmp/semgrep-rules checkout -q 0f5a85ceab1b82b193d0eaa418784c932d237d68
      - run: pip install semgrep==1.187.0
      - name: Semgrep CE (new findings only)
        env: {SEMGREP_SEND_METRICS: "off", SEMGREP_ENABLE_VERSION_CHECK: "0"}
        run: |
          semgrep scan --metrics off --config /tmp/semgrep-rules/python --baseline-commit ${{ github.event.pull_request.base.sha }} --sarif --output scan.sarif --error .
```

`configs/codeql.yml`은 `security-extended` 스위트의 CodeQL 워크플로이며(Python은 `build-mode: none`), 차단은 저장소 규칙 세트의 "Require code scanning results"로 설정하라고 적습니다. 생성된 YAML 네 벌은 모두 YAML로 파싱됩니다. 생성된 Semgrep·Opengrep `--baseline-commit` 명령과 Bandit 단계는 이 기기에서 로컬 git 저장소로 실행해 확인했습니다(Bandit: 기준선 없이 3건 → 종료 1, 기준선과 함께 0건 → 종료 0). **GitHub Actions 위에서는 실행하지 않았습니다.**

## 스캔 범위 동등성 (flask)

Semgrep CE·Opengrep·Bandit은 기본으로 PR이 바꾼 파일만 스캔합니다. 같은 20 PR을 `--scope full`(전체 트리)로 다시 실행해 비교했습니다. 정책 8개 모두 차단 PR 수와 신규 경고 수가 같았습니다. Bandit 계열은 2/20 차단에 신규 경고 12건, 나머지는 0이었습니다. 전체 트리 스캔 실행은 280.9 s가 걸렸습니다.

## 처리량

| 실행 | PR | 대상 언어 파일을 바꾼 PR / 바뀐 파일 | 재생 | PR/분 | 전체 |
|---|---|---|---|---|---|
| flask, opengrep + bandit | 100 | 54 / 215 | 128.5 s | 46.7 | 144.4 s |
| flask, semgrep + opengrep + bandit + CodeQL | 20 | 14 / 43 | 1040.2 s | 1.15 | 1106.7 s |
| express, semgrep + opengrep + CodeQL | 20 | 7 / 22 | 548.2 s | 2.19 | 621.1 s |
| chi, semgrep + opengrep + gosec + CodeQL(autobuild) | 20 | 18 / 55 | 302.2 s | 3.97 | 307.8 s |
| gson, semgrep + opengrep + CodeQL(JDK) | 20 | 18 / 68 | 605.9 s | 1.98 | 611.4 s |

flask 100 PR 실행은 `opengrep:high`를 골랐습니다(0/100 차단, 95% 상한 4%). `bandit:all`은 14/100 PR을 막았습니다(신규 경고 105건).

## 저장소별 근거 표


### pallets/flask @ `49943b5a94413a530761350f04e896f76e8d620e`

- 언어: python 100% (83 files)
- PR: 최근 20개 머지 커밋, 그중 대상 언어 파일을 바꾼 PR 14개, 바뀐 파일 43개
- 스캐너: semgrep 1.187.0, opengrep 2.1.0, bandit 1.9.4, codeql-default-python 2.27.6, codeql-extended-python 2.27.6; 실패 0
- 시간: 재생 1040.2 s(1.15 PR/분), 전체 1106.7 s
- 추천: 차단 `semgrep+codeql-ext`

| 정책 | 차단 PR (95% CI) | 신규 경고/PR 평균 | head 기존 경고 | 전체 스캔 s | E1 Recall_loc (벤치마크) | E2 | 한도 |
|---|---|---|---|---|---|---|---|
| `semgrep+codeql-ext` | 0/20 (0%–17%) | 0.00 | 37 | 57.3 | — | python 13.5 | 맞음 |
| `codeql:security-extended` | 0/20 (0%–17%) | 0.00 | 8 | 15.0 | — | python 13.2 | 맞음 |
| `codeql:default` | 0/20 (0%–17%) | 0.00 | 8 | 35.2 | — | python 13.2 | 맞음 |
| `opengrep:high` | 0/20 (0%–17%) | 0.00 | 6 | 2.9 | — | python 12.0 | 맞음 |
| `semgrep:high` | 0/20 (0%–17%) | 0.00 | 6 | 42.3 | — | python 12.0 | 맞음 |
| `codeql:security-extended:high` | 0/20 (0%–17%) | 0.00 | 8 | 15.0 | — | python 11.4 | 맞음 |
| `opengrep:all` | 0/20 (0%–17%) | 0.00 | 28 | 2.9 | — | python 10.0 | 맞음 |
| `semgrep:all` | 0/20 (0%–17%) | 0.00 | 29 | 42.3 | — | python 10.0 | 맞음 |
| `bandit:all` | 2/20 (1%–32%) | 0.60 | 1081 | 1.7 | — | python 9.3 | 맞음 |
| `opengrep+bandit` | 2/20 (1%–32%) | 0.60 | 1109 | 4.6 | — | python 8.4 | 맞음 |
| `semgrep+bandit` | 2/20 (1%–32%) | 0.60 | 1110 | 44.0 | — | python 8.4 | 맞음 |
| `bandit:high` | 0/20 (0%–17%) | 0.00 | 3 | 1.7 | — | python -3.3 | 맞음 |

차단을 만든 규칙: `bandit:all`: `bandit:B101` ×12; `opengrep+bandit`: `bandit:B101` ×12; `semgrep+bandit`: `bandit:B101` ×12

억제 주석(head): bandit 0, codeql 0, gosec 0, semgrep 0

### expressjs/express @ `43fca52d28a422c8be48fd489cbd4f2d6152bab6`

- 언어: javascript 100% (142 files)
- PR: 최근 20개 first-parent 커밋(squash 머지), 그중 대상 언어 파일을 바꾼 PR 7개, 바뀐 파일 22개
- 스캐너: semgrep 1.187.0, opengrep 2.1.0, codeql-default-javascript 2.27.6, codeql-extended-javascript 2.27.6; 실패 0
- 시간: 재생 548.2 s(2.19 PR/분), 전체 621.1 s
- 추천: 차단 `opengrep:all`

| 정책 | 차단 PR (95% CI) | 신규 경고/PR 평균 | head 기존 경고 | 전체 스캔 s | E1 Recall_loc (벤치마크) | E2 | 한도 |
|---|---|---|---|---|---|---|---|
| `opengrep:all` | 0/20 (0%–17%) | 0.00 | 49 | 0.7 | — | — | 맞음 |
| `opengrep:high` | 0/20 (0%–17%) | 0.00 | 0 | 0.7 | — | — | 맞음 |
| `codeql:security-extended` | 0/20 (0%–17%) | 0.00 | 5 | 11.7 | — | — | 맞음 |
| `codeql:security-extended:high` | 0/20 (0%–17%) | 0.00 | 1 | 11.7 | — | — | 맞음 |
| `opengrep+codeql-ext` | 0/20 (0%–17%) | 0.00 | 54 | 12.4 | — | — | 맞음 |
| `semgrep:all` | 0/20 (0%–17%) | 0.00 | 48 | 13.0 | — | — | 맞음 |
| `semgrep:high` | 0/20 (0%–17%) | 0.00 | 0 | 13.0 | — | — | 맞음 |
| `codeql:default` | 0/20 (0%–17%) | 0.00 | 5 | 23.5 | — | — | 맞음 |
| `semgrep+codeql-ext` | 0/20 (0%–17%) | 0.00 | 53 | 24.7 | — | — | 맞음 |

억제 주석(head): bandit 0, codeql 0, gosec 0, semgrep 0

### go-chi/chi @ `c64ed7d6635f33a8b2feaff7dcfa55677023ac7d`

- 언어: go 100% (90 files)
- PR: 최근 20개 first-parent 커밋(squash 머지), 그중 대상 언어 파일을 바꾼 PR 18개, 바뀐 파일 55개
- 스캐너: semgrep 1.187.0, opengrep 2.1.0, gosec 2.30.0, codeql-default-go 2.27.6, codeql-extended-go 2.27.6; 실패 0
- 시간: 재생 302.2 s(3.97 PR/분), 전체 307.8 s
- 추천: 차단 `opengrep:all`

| 정책 | 차단 PR (95% CI) | 신규 경고/PR 평균 | head 기존 경고 | 전체 스캔 s | E1 Recall_loc (벤치마크) | E2 | 한도 |
|---|---|---|---|---|---|---|---|
| `opengrep:all` | 0/20 (0%–17%) | 0.00 | 26 | 0.2 | — | — | 맞음 |
| `opengrep:high` | 0/20 (0%–17%) | 0.00 | 1 | 0.2 | — | — | 맞음 |
| `gosec:all` | 0/20 (0%–17%) | 0.00 | 70 | 0.9 | — | — | 맞음 |
| `gosec:high` | 0/20 (0%–17%) | 0.00 | 2 | 0.9 | — | — | 맞음 |
| `semgrep:all` | 0/20 (0%–17%) | 0.00 | 26 | 3.9 | — | — | 맞음 |
| `semgrep:high` | 0/20 (0%–17%) | 0.00 | 1 | 3.9 | — | — | 맞음 |
| `codeql:security-extended` | 0/20 (0%–17%) | 0.00 | 1 | 4.1 | — | — | 맞음 |
| `codeql:security-extended:high` | 0/20 (0%–17%) | 0.00 | 0 | 4.1 | — | — | 맞음 |
| `opengrep+codeql-ext` | 0/20 (0%–17%) | 0.00 | 27 | 4.4 | — | — | 맞음 |
| `semgrep+codeql-ext` | 0/20 (0%–17%) | 0.00 | 27 | 8.0 | — | — | 맞음 |
| `codeql:default` | 0/20 (0%–17%) | 0.00 | 1 | 18.9 | — | — | 맞음 |

억제 주석(head): bandit 0, codeql 0, gosec 0, semgrep 0

### google/gson @ `ed271aa1fd9948f24e0b68f0db2cf9ed7fa52400`

- 언어: java 100% (271 files)
- PR: 최근 20개 first-parent 커밋(squash 머지), 그중 대상 언어 파일을 바꾼 PR 18개, 바뀐 파일 68개
- 스캐너: semgrep 1.187.0, opengrep 2.1.0, codeql-default-java 2.27.6, codeql-extended-java 2.27.6; 실패 0
- 시간: 재생 605.9 s(1.98 PR/분), 전체 611.4 s
- 추천: 차단 `codeql:security-extended`

| 정책 | 차단 PR (95% CI) | 신규 경고/PR 평균 | head 기존 경고 | 전체 스캔 s | E1 Recall_loc (벤치마크) | E2 | 한도 |
|---|---|---|---|---|---|---|---|
| `codeql:security-extended` | 0/20 (0%–17%) | 0.00 | 0 | 9.8 | — | java 62.0 | 맞음 |
| `codeql:default` | 0/20 (0%–17%) | 0.00 | 0 | 41.2 | — | java 55.8 | 맞음 |
| `codeql:security-extended:high` | 0/20 (0%–17%) | 0.00 | 0 | 9.8 | — | java 52.9 | 맞음 |
| `opengrep+codeql-ext` | 0/20 (0%–17%) | 0.00 | 1 | 10.4 | — | java 44.5 | 맞음 |
| `semgrep+codeql-ext` | 0/20 (0%–17%) | 0.00 | 0 | 17.0 | — | java 41.1 | 맞음 |
| `opengrep:all` | 0/20 (0%–17%) | 0.00 | 1 | 0.6 | — | java 40.7 | 맞음 |
| `semgrep:all` | 0/20 (0%–17%) | 0.00 | 0 | 7.2 | — | java 34.9 | 맞음 |
| `opengrep:high` | 0/20 (0%–17%) | 0.00 | 1 | 0.6 | — | java 3.6 | 맞음 |
| `semgrep:high` | 0/20 (0%–17%) | 0.00 | 0 | 7.2 | — | java 1.6 | 맞음 |

억제 주석(head): bandit 0, codeql 0, gosec 0, semgrep 0

## 확인하지 않은 것

- 실제 계정, GitHub Actions 등 원격 환경: 검증하지 않았습니다.
- 비공개 저장소, 수천 PR 규모의 저장소, Windows.
- 차단·경고가 정당했는지(오탐 판정)와 E1 재현율 열: 사람 판정이 없고, v0.3.0의 벤치마크 요약에는 E1이 없습니다.
- 첫 스캔은 v0.3 작업 중 코드로 실행했습니다. 최종 코드로 다시 스캔하지는 않았고, 최종 코드로는 재채점만 했습니다.
