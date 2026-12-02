# CodeQL와 OWASP BenchmarkPython의 SQL 인젝션 0건 (v0.3 조사)

v0.2 E2에서 CodeQL(`python-code-scanning`, `python-security-extended`)은 BenchmarkPython의 `sqli` 범주(테스트 16개, 실제 취약 5개)에서 경고를 **하나도** 내지 않았다. 원인을 실험으로 확인했다.

## 결론

1. **싱크를 인식하지 못한다(16개 전부).** 모든 `sqli` 테스트 케이스는 DB 연결을 벤치마크 내부 도우미 함수 `helpers.db_sqlite.get_connection()`으로 얻는다. 이 함수 안에서는 `sqlite3.connect(...)`를 반환할 뿐이다. 하지만 CodeQL Python 라이브러리의 PEP 249 모델은 `sqlite3.connect()`를 import에서 바로 따라가는 API 그래프로 싱크(`cursor().execute(...)`)를 찾는다. 그래서 프로젝트 안 함수의 반환값으로 넘어온 연결은 따라가지 못했다.
2. **나머지 3개는 소스나 전파를 인식하지 못한다.** 싱크 문제를 없애도 실제 취약 5개 중 2개만 탐지되었다. 놓친 3개는 다음 중 하나다.
   - 입력이 벤치마크의 요청 래퍼(`helpers/separate_request.py`)를 거쳐 들어온다(2개).
   - 값이 `configparser`의 `set`/`get`을 거쳐 전파된다(1개).
   - 모델이 없는 래퍼나 라이브러리는 CodeQL 기본 쿼리의 소스와 전파 단계에서 빠진다.

따라서 E2 Python에서 CodeQL의 `sqli` J=0은 **"CodeQL이 SQL 인젝션을 못 찾는다"가 아니라 "이 벤치마크의 코드 모양(도우미 함수로 얻은 연결, 요청 래퍼)에서 못 찾는다"는 뜻**이다. 실제 코드에도 같은 패턴(직접 만든 DB 도우미)이 흔하므로, 정책 선택에는 의미 있는 미탐이다. 이 결과는 BenchmarkPython 0.1(`f1291485`)과 `codeql/python-queries` 1.9.2에 대한 것이다.

## 실험

| 입력 | `py/sql-injection` 결과 | 실제 취약 5개 중 탐지 | 거짓 11개 중 경고 |
|---|---|---|---|
| 원본 `f1291485` | 0 | 0 | 0 |
| `sqli` 16개 파일에서 `get_connection()` 호출 한 줄만 `sqlite3.connect(helpers.db_sqlite.DB_PATH)`로 바꾼 사본 | 2 | 2(`BenchmarkTest00454`, `00455`) | 0 |

탐지된 2개는 Flask `request.headers`에서 직접 읽은 값이 base64 왕복(`00454`)이나 사전(`00455`)을 거친 경우다. 놓친 3개는 다음과 같다.

- `00283`, `00284`: 요청 래퍼에서 입력을 얻는다(`00283`은 `00455`와 같은 사전 전파라서, 차이는 소스뿐이다).
- `00099`: `configparser`를 거친다.

환경: CodeQL CLI 2.27.6(osx64 번들), `build-mode none`, 호스트 실행, 2026-12-02.

재현(BenchmarkPython은 GPL-3.0이라 이 저장소에 넣지 않는다. 사본은 작업 디렉터리에만 둔다):

```bash
W=/tmp/cq-sqli; mkdir -p $W/orig $W/direct
git -C data/owasp/BenchmarkPython archive f1291485808b66e20ddb6b01b10dc71b3df8c8ba | tar -x -C $W/orig
git -C data/owasp/BenchmarkPython archive f1291485808b66e20ddb6b01b10dc71b3df8c8ba | tar -x -C $W/direct
for f in $(grep ',sqli,' $W/direct/expectedresults-0.1.csv | cut -d, -f1); do
  sed -i.bak 's/con = helpers.db_sqlite.get_connection()/import sqlite3; con = sqlite3.connect(helpers.db_sqlite.DB_PATH)/' \
      $W/direct/testcode/$f.py
done
for v in orig direct; do
  codeql database create $W/db-$v --language=python --source-root=$W/$v --build-mode=none --overwrite
  codeql database analyze $W/db-$v 'codeql/python-queries@1.9.2:Security/CWE-089/SqlInjection.ql' \
      --format=sarif-latest --output=$W/$v.sarif --no-download
done
```

## 하지 않은 것

- CodeQL 모델 확장(Models as Data)으로 도우미 함수를 싱크 경로로 알려 주는 실험. 정책 비교는 "기본 쿼리 그대로"를 측정하므로 벤치마크 수치에는 넣지 않는다.
- BenchmarkPython의 다른 범주에서도 같은 도우미 패턴이 탐지에 영향을 주는지 범주별로 확인하는 일. 예: `helpers/ldap.py`를 쓰는 `ldapi`.
