"""install.sh fetch(): фактический лимит размера для curl (§3 review).

curl --max-filesize НЕ ограничивает ответы без известного Content-Length,
поэтому ветка curl обязана проверять фактический размер скачанного файла —
как ветка wget уже делает. Проверяется ПОВЕДЕНИЕ функции fetch() в
изолированной среде: функция извлекается из install.sh и запускается в sh
со СТАБ-ом curl (никаких реальных сетевых запросов, сам установщик не
запускается).

Запуск: python -m unittest discover -s tests -v
"""
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[1]

CURL_STUB = r"""#!/bin/sh
# stab curl: поведение задаётся STUB_MODE / STUB_SIZE / STUB_RC
dest=""
prev=""
for a in "$@"; do
  if [ "$prev" = "-o" ]; then dest="$a"; fi
  prev="$a"
done
if [ -n "$STUB_TOUCH" ]; then
  printf 'CURL-RAN' > "$STUB_TOUCH"
fi
if [ "${STUB_MODE:-fail}" = "ok" ]; then
  if [ "${STUB_SIZE:-0}" -gt 0 ]; then
    head -c "${STUB_SIZE}" /dev/zero > "${dest}" || exit 9
  else
    : > "${dest}"
  fi
  exit "${STUB_RC:-0}"
fi
exit "${STUB_RC:-3}"
"""


def extract_fetch(sh_text: str) -> str:
    """Тело функции fetch() из install.sh (от 'fetch() {' до закрывающей
    '}' в начале строки) — запускается В ТКАНИ sandbox-скрипта."""
    lines = sh_text.split("\n")
    try:
        i = lines.index("fetch() {")
    except ValueError:
        raise AssertionError("fetch() not found in install.sh")
    j = i + 1
    while lines[j] != "}":
        j += 1
    # lines[i:j+1]: ВКЛЮЧАЯ закрывающую '}' функции — без неё песочница
    # становится синтаксически неверной
    return "\n".join(lines[i:j + 1])


class FetchLimitTests(unittest.TestCase):
    maxDiff = None

    @classmethod
    def setUpClass(cls):
        cls.fetch_body = extract_fetch(
            (REPO / "install.sh").read_text(encoding="utf-8"))

    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.dir = pathlib.Path(self.td.name)
        self.addCleanup(self.td.cleanup)
        self.bin_dir = self.dir / "bin"
        self.bin_dir.mkdir()
        curl = self.bin_dir / "curl"
        curl.write_text(CURL_STUB, encoding="utf-8", newline="\n")
        curl.chmod(0o755)
        self.script = self.dir / "sandbox.sh"
        self.script.write_text(
            "#!/bin/sh\n"
            "err() { printf 'error: %s\\n' \"$*\" >&2; exit 1; }\n"
            + self.fetch_body + "\n"
            "fetch \"$1\" \"$2\" \"$3\"\n",
            encoding="utf-8", newline="\n")
        self.script.chmod(0o755)
        self.dest = self.dir / "target.out"

    def _run(self, max_bytes, stub_mode="ok", stub_size=0, stub_rc=0,
             url="https://example.test/artifact"):
        env = dict(os.environ)
        env["PATH"] = str(self.bin_dir) + \
            (";" if sys.platform == "win32" else ":") + env.get("PATH", "")
        env["STUB_MODE"] = str(stub_mode)
        env["STUB_SIZE"] = str(stub_size)
        env["STUB_RC"] = str(stub_rc)
        r = subprocess.run(
            ["sh", str(self.script), url, str(self.dest), str(max_bytes)],
            capture_output=True, text=True, timeout=60, env=env)
        return r.returncode, (r.stdout + r.stderr)

    def test_curl_below_limit_installs(self):
        rc, out = self._run(1000, stub_mode="ok", stub_size=10)
        self.assertEqual(rc, 0, out)
        self.assertTrue(self.dest.is_file())
        self.assertEqual(self.dest.stat().st_size, 10)
        self.assertFalse(pathlib.Path(str(self.dest) + ".tmp").exists())

    def test_curl_exactly_at_limit_installs(self):
        rc, out = self._run(100, stub_mode="ok", stub_size=100)
        self.assertEqual(rc, 0, out)
        self.assertTrue(self.dest.is_file())
        self.assertEqual(self.dest.stat().st_size, 100)

    def test_curl_over_limit_refused(self):
        rc, out = self._run(100, stub_mode="ok", stub_size=101)
        self.assertNotEqual(rc, 0)
        self.assertIn("exceeds size limit", out)
        self.assertFalse(self.dest.exists(), "target must not be created")
        self.assertFalse(
            pathlib.Path(str(self.dest) + ".tmp").exists(),
            "temp file must be deleted on size-limit violation")

    def test_curl_failure_refused(self):
        rc, out = self._run(1000, stub_mode="fail", stub_rc=3)
        self.assertNotEqual(rc, 0)
        self.assertIn("download failed", out)
        self.assertFalse(self.dest.exists())
        self.assertFalse(pathlib.Path(str(self.dest) + ".tmp").exists())

    def test_curl_empty_response_refused(self):
        rc, out = self._run(1000, stub_mode="ok", stub_size=0)
        self.assertNotEqual(rc, 0)
        self.assertIn("empty response", out)
        self.assertFalse(self.dest.exists())
        self.assertFalse(pathlib.Path(str(self.dest) + ".tmp").exists())

    def test_existing_target_not_replaced_by_invalid_download(self):
        self.dest.write_bytes(b"GOOD")
        rc, out = self._run(100, stub_mode="ok", stub_size=500)
        self.assertNotEqual(rc, 0)
        self.assertEqual(self.dest.read_bytes(), b"GOOD")
        rc, out = self._run(1000, stub_mode="fail", stub_rc=22)
        self.assertNotEqual(rc, 0)
        self.assertEqual(self.dest.read_bytes(), b"GOOD")

    def test_non_https_url_refused(self):
        rc, out = self._run(1000, stub_mode="ok", stub_size=5,
                            url="http://example.test/artifact")
        self.assertNotEqual(rc, 0)
        self.assertIn("non-https", out)
        self.assertFalse(self.dest.exists())

    def test_fetch_body_has_actual_size_check(self):
        """Ветка curl обязана проверять фактический размер (страховка на
        случай регрессии: проверка не должна остаться только в wget)."""
        curl_branch = self.fetch_body.split("elif command -v wget")[0]
        self.assertIn("--max-filesize", curl_branch)
        self.assertIn("wc -c", curl_branch)
        self.assertIn("exceeds size limit", curl_branch)


if __name__ == "__main__":
    unittest.main()
