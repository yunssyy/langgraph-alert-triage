#!/usr/bin/env bash
# 运行 tests/ 下的全部单测(标准库 unittest,零 API 成本、确定性)。
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

PY=python3
command -v "$PY" >/dev/null 2>&1 || PY=python

shopt -s nullglob
tests=(tests/test_*.py)
if [ ${#tests[@]} -eq 0 ]; then
  echo "未发现测试文件(tests/test_*.py)"
  exit 0
fi

fail=0
for t in "${tests[@]}"; do
  echo "== $t =="
  "$PY" "$t" || fail=1
done
exit $fail
