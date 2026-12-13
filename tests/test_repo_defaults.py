"""Конфигурация репозитория: активные production defaults для получения
релизов обязаны указывать на ФОРК (§4 review).

Проверяются ТОЛЬКО строки-присваивания и однострочники установки — то, что
реально участвует в получении релизов/установке. Исторические упоминания
upstream и attribution (подходы confeden/Antigravity, GPL/MIT источники
сигнатур) проверками НЕ охватываются и не должны вызывать ложных
срабатываний.

Запуск: python -m unittest discover -s tests -v
"""
import pathlib
import re
import unittest

REPO = pathlib.Path(__file__).resolve().parents[1]
FORK = "Ivan-Mor/agy-unlock"


def read(*parts) -> str:
    return (REPO / pathlib.Path(*parts)).read_text(encoding="utf-8")


class PatcherRepoDefaultTests(unittest.TestCase):
    """Автообновление патчера ходит в UPDATE_REPO."""

    def test_update_repo_points_at_fork(self):
        m = re.search(r'^UPDATE_REPO = "([^"]+)"',
                      read("patcher.py"), re.M)
        self.assertIsNotNone(m, "UPDATE_REPO assignment not found")
        self.assertEqual(m.group(1), FORK)

    def test_banner_repo_points_at_fork(self):
        m = re.search(r'github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)"',
                      read("patcher.py"))
        self.assertIsNotNone(m)
        self.assertEqual(m.group(1), FORK)


class InstallerRepoDefaultTests(unittest.TestCase):
    """Установщики качают релизы из $DefaultRepo / DEFAULT_REPO."""

    def test_install_ps1_default_repo(self):
        m = re.search(r"^\$DefaultRepo = '([^']+)'",
                      read("install.ps1"), re.M)
        self.assertIsNotNone(m)
        self.assertEqual(m.group(1), FORK)

    def test_install_sh_default_repo(self):
        m = re.search(r'^DEFAULT_REPO="([^"]+)"', read("install.sh"), re.M)
        self.assertIsNotNone(m)
        self.assertEqual(m.group(1), FORK)

    def test_install_one_liners_use_fork(self):
        """Однострочники установки в install.ps1 / install.sh /
        install.cmd / README — это ТОЖЕ каналы получения релизов."""
        for name in ("install.ps1", "install.sh", "install.cmd"):
            text = read(name)
            self.assertNotIn("raw.githubusercontent.com/trustybird/", text,
                             f"{name}: upstream one-liner found")
            self.assertIn(f"raw.githubusercontent.com/{FORK}/", text)
        readme = read("README.md")
        self.assertNotIn("raw.githubusercontent.com/trustybird/", readme)
        self.assertIn(f"raw.githubusercontent.com/{FORK}/main/install.ps1",
                      readme)
        self.assertIn(f"raw.githubusercontent.com/{FORK}/main/install.sh",
                      readme)

    def test_readme_release_link_points_at_fork(self):
        readme = read("README.md")
        self.assertIn(f"https://github.com/{FORK}/releases/latest", readme)
        self.assertNotIn("github.com/trustybird/agy-unlock/releases", readme)


class NoUpstreamInActiveDefaultsTests(unittest.TestCase):
    """Ни в одном production-файле не осталось активных ссылок на
    upstream для получения релизов. Attribution не трогается — но сейчас
    upstream-упоминаний в production-файлах нет вовсе, и это тоже
    фиксируется (регрессия 'вернули trustybird в default' будет замечена)."""

    def test_no_upstream_default_anywhere_in_production_files(self):
        for name in ("patcher.py", "install.ps1", "install.sh",
                     "install.cmd", "README.md",
                     "docs/release-verification.md"):
            self.assertNotIn("trustybird/agy-unlock", read(name),
                             f"{name} still references the upstream default")

    def test_attribution_left_intact(self):
        """Историческая attribution НЕ «зафиксена» вместе с default:
        ссылки на исходные проекты в документации остаются на месте."""
        readme = read("README.md")
        self.assertIn("confeden/Antigravity", readme)


if __name__ == "__main__":
    unittest.main()
