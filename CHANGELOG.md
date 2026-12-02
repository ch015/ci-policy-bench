# Changelog

이 프로젝트의 주요 변경 사항입니다. 형식은 [Keep a Changelog](https://keepachangelog.com/ko/1.1.0/)를 따르고, 버전은 [Semantic Versioning](https://semver.org/lang/ko/)을 따릅니다. 1.0 전에는 결과 파일과 명령의 호환성이 보장되지 않습니다.

## [0.3.0] - 2026-12-03

v0.3의 목표는 "외부 사용자가 자기 저장소에 바로 쓰는 도구"입니다.

### 추가

- **`cpb advise --repo <로컬 clone>`**: 저장소의 최근 PR(머지 커밋, 또는 squash 머지 저장소면 first-parent 커밋)을 재생합니다. 후보 정책별로 다음을 측정합니다.
  - 차단 PR 비율(Clopper-Pearson 95% 구간)
  - PR당 신규 경고
  - head에 이미 있는 경고
  - 전체 스캔 시간과 PR당 스캔 시간
  - 억제 주석

  측정값을 벤치마크의 E1 재현율·E2 점수와 함께 표로 보여 주고, 사용자 한도(`--max-block-rate`, `--max-ci-seconds`, `--bound`, `--prefer`) 안에서 차단 정책과 보고 전용 정책을 고릅니다. 출력은 다음과 같습니다.
  - `advise.html`(단일 파일), `advise.md`, `advise.json`, `new-alerts.sarif`
  - `configs/`(`--baseline-commit`을 쓰는 GitHub Actions 워크플로, CodeQL 워크플로, 주의 사항)

  `--rescore`는 다시 스캔하지 않고 한도만 바꿔 다시 고릅니다. 종료 코드는 0(추천함), 2(입력 오류), 3(한도를 만족하는 정책 없음), 4(스캐너 실패)입니다. 언어는 Python, JavaScript/TypeScript, Java, Go를 자동 감지합니다.
- **`cpb setup`**과 **`cpb tools`**: 다음을 `CPB_HOME`(기본 `~/.cache/ci-policy-bench`)에 설치하고 확인합니다. 모든 내려받기는 고정 sha256 또는 해시 고정 요구 사항 파일로 검증합니다.
  - 기본: 2024-12-13 semgrep-rules 스냅샷, Opengrep 2.1.0, Bandit 1.9.4
  - 선택: Semgrep CE 1.187.0, gosec 2.30.0과 Go 1.27.4, Temurin JDK 21.0.13.1(CodeQL Java 추출용), CodeQL 2.27.6(약관 동의 시, JDK도 함께)
- **`cpb fetch tool`**: 고정 스캐너를 설치합니다(단일 바이너리, tar.gz, 해시 고정 pip).
- **새 도구 어댑터**: Opengrep 엔진(`engine: opengrep`), gosec(Go 툴체인 필요, 모듈 내려받기 끔).
- **도구 반복 실행 규칙**(`repeat: 3`): Semgrep 계열을 스냅샷마다 3번 실행합니다. 다수결 경고 집합으로 채점하고, 실행별 점추정과 불안정 경고 수를 보고합니다.
- **E1 전체 적격 표본(실행은 미완료)**:
  - `cpb sample --max-per-project 0`으로 프로젝트당 여러 CVE를 허용합니다.
  - `experiments/v0.3-recall.yaml`은 `limit` 없이 299건을 선택합니다.
  - **실행은 133건에서 중지했습니다(소유자 결정). 부분 결과이며 전체 표본 추정이 아닙니다.** `cpb run`은 모든 대상이 끝난 뒤에 결과 파일을 쓰므로 부분 실행은 집계하지 않았습니다. 같은 명령을 다시 실행하면 끝난 도구 실행은 실행 캐시에서 읽습니다(README "E1").
  - CodeQL DB를 커밋마다 지웁니다.
  - 긴 실행의 진행 줄을 출력합니다.
- **E2 확장**: OWASP Benchmark Java(`experiments/v0.3-owasp-java.yaml`)를 추가하고 Python은 v0.3 도구로 다시 실행했습니다. CodeQL Java는 JDK가, CodeQL Go는 autobuild가 필요합니다.
- **`cpb bench-summary`**: advise가 싣는 벤치마크 요약(`resources/benchmark-summary.json`)을 만듭니다. v0.3.0의 요약은 E2(Python·Java)만 담고 E1은 없습니다. advise는 E1이 없으면 E2 점수로 순위를 정하고, 둘 다 없으면 차단 비율과 스캔 시간으로 정합니다.
- **판정 풀에 E1 V⁺ 잔존 경고를 넣었습니다**(`cpb triage sample <recall 실행>`).
- **문서**: `docs/codeql-sqli-owasp-python.md`(CodeQL SQLi 0건 원인 조사), `docs/advise-validation.md`(공개 저장소 실사용 검증), SECURITY.md, CHANGELOG.md.

### 변경

- 실행 캐시 키에서 패키지 전체 해시를 빼고, 도구 실행 코드(`tools/`, `snapshot.py`)의 해시만 넣습니다. 채점·보고서·advise 코드를 고쳐도 여러 시간 걸린 도구 실행을 버리지 않습니다. 실행 ID는 여전히 패키지 전체를 해시합니다.
- 억제 주석 채굴이 gosec `#nosec`(Go)도 셉니다.
- 휠에 `specs/`를 `ci_policy_bench/_specs`로 포함합니다(`uv tool install`로 설치해도 `cpb setup`이 동작).
- Bandit을 SARIF 포매터 대신 JSON 포매터로 실행하고 SARIF로 변환합니다. 빈 파일에서 SARIF 포매터가 비정상 종료해 E1 실행이 멈췄기 때문입니다. 읽을 수 없는 SARIF는 실행 전체가 아니라 그 도구만 실패로 처리합니다.

### 수정

- 합집합 정책(예: `semgrep+codeql-ext`)이 추천되면 advise의 `configs/` 작성이 `KeyError`로 실패하던 문제.
- 생성된 Bandit 단계가 GNU 전용 `xargs -a`/`-r`을 쓰던 문제.

## [0.2.0] - 2026-11-30

- GitHub Advisory Database 수정 커밋으로 E1(14건)을 실행했고, OWASP BenchmarkPython으로 E2(Youden J)를, 저장소 4개 PR 20개로 E3 파일럿을 실행했습니다. 모두 고정 Semgrep CE 1.187.0과 CodeQL 2.27.6을 썼습니다.
- `--network none` 컨테이너 실행, 실행 캐시, 호스트 대체 실행, 맹검 판정 도구, FBR 다중 대치를 추가했습니다.
- 구현 검토 반영: 판정 양식 맹검, 캐시 키, GHSA 링크 파싱 등.

## [0.1.0] - 2026-11-29

- 설계 문서, 파이프라인(select → tools → score → report), Recall_fix·RAR·우연 수준·사전 등록 판정 규칙, 오프라인 합성 샘플.
