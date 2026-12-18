from html.parser import HTMLParser
from pathlib import Path
import re
import unittest

ROOT_DIR = Path(__file__).resolve().parent.parent


class _StrictCSPHTMLValidator(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.inline_event_handlers: list[tuple[str, str]] = []
        self.scripts_without_nonce: list[dict[str, str | None]] = []
        self.script_count = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = dict(attrs)
        for attr_name in attr_map:
            if attr_name.lower().startswith("on"):
                self.inline_event_handlers.append((tag, attr_name))
        if tag.lower() == "script":
            self.script_count += 1
            if attr_map.get("nonce") != "{{CSP_NONCE}}":
                self.scripts_without_nonce.append(attr_map)


class StaticTemplatesAndHardeningTests(unittest.TestCase):
    """Pure-stdlib PyUnit checks verifying CSP compliance, pinned deps, and container hardening."""

    def test_index_template_strict_csp_nonces_and_no_inline_handlers(self) -> None:
        index_html = (ROOT_DIR / "templates" / "index.html").read_text(encoding="utf-8")
        self.assertTrue(index_html.lstrip().startswith("<!DOCTYPE html>"))
        self.assertTrue(index_html.rstrip().endswith("</html>"))
        self.assertNotIn('"""', index_html)

        validator = _StrictCSPHTMLValidator()
        validator.feed(index_html)
        self.assertEqual(validator.inline_event_handlers, [])
        self.assertEqual(validator.scripts_without_nonce, [])
        self.assertGreaterEqual(validator.script_count, 3)
        self.assertNotIn("cdn.tailwindcss.com", index_html)

    def test_login_template_clean_and_strict_csp_nonce(self) -> None:
        login_html = (ROOT_DIR / "templates" / "login.html").read_text(encoding="utf-8")
        self.assertTrue(login_html.lstrip().startswith("<!DOCTYPE html>"))
        self.assertTrue(login_html.rstrip().endswith("</html>"))
        self.assertIn('src="/static/i18n.js"', login_html)
        validator = _StrictCSPHTMLValidator()
        validator.feed(login_html)
        self.assertEqual(validator.inline_event_handlers, [])
        self.assertEqual(validator.scripts_without_nonce, [])
        self.assertEqual(validator.script_count, 2)

    def test_i18n_dictionary_completeness_and_chart_null_return_guard(self) -> None:
        i18n_path = ROOT_DIR / "static" / "i18n.js"
        self.assertTrue(i18n_path.is_file())
        i18n_src = i18n_path.read_text(encoding="utf-8")

        expected_langs = ("de", "en", "fr", "es", "it")
        lang_keys: dict[str, set[str]] = {}
        for match in re.finditer(
            r"^\s{8}(de|en|fr|es|it):\s*\{(.*?)^\s{8}\}",
            i18n_src,
            flags=re.M | re.S,
        ):
            lang_code = match.group(1)
            keys = set(
                re.findall(
                    r"^\s{12}[\x27\"]([a-zA-Z0-9_.-]+)[\x27\"]\s*:",
                    match.group(2),
                    flags=re.M,
                )
            )
            lang_keys[lang_code] = keys

        self.assertEqual(set(lang_keys.keys()), set(expected_langs))
        base_keys = lang_keys["de"]
        self.assertGreaterEqual(len(base_keys), 300)
        for lang_code in expected_langs:
            self.assertEqual(
                lang_keys[lang_code],
                base_keys,
                f"Language '{lang_code}' key mismatch vs 'de'",
            )

        used_keys: set[str] = set()
        for tpl_name in ("index.html", "login.html"):
            tpl_text = (ROOT_DIR / "templates" / tpl_name).read_text(encoding="utf-8")
            self.assertIn('src="/static/i18n.js"', tpl_text)
            for attr in (
                "data-i18n",
                "data-i18n-placeholder",
                "data-i18n-title",
                "data-i18n-aria",
            ):
                used_keys.update(
                    re.findall(rf"{attr}=[\x27\"]([a-zA-Z0-9_.-]+)[\x27\"]", tpl_text)
                )
            used_keys.update(
                re.findall(r"\bt\(\s*[\x27\"]([a-zA-Z0-9_.-]+)[\x27\"]", tpl_text)
            )

        self.assertEqual(sorted(used_keys - base_keys), [])

        # Guard against null returnGross / ttwror causing flat 0% performance line graph
        index_html = (ROOT_DIR / "templates" / "index.html").read_text(encoding="utf-8")
        self.assertIn("function extractPointEuroValue(", index_html)
        self.assertIn("function computeReturnPctSeries(", index_html)
        self.assertNotIn("p.values?.returnGross !== undefined", index_html)
        self.assertNotIn("p.values?.ttwror !== undefined", index_html)

    def test_requirements_exact_pins_and_no_pydantic_core(self) -> None:
        lines = [
            line.strip()
            for line in (ROOT_DIR / "requirements.txt")
            .read_text(encoding="utf-8")
            .splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]
        self.assertGreaterEqual(len(lines), 4)
        for req in lines:
            self.assertRegex(req, r"^[a-zA-Z0-9_\-]+==[0-9]+\.[0-9]+(\.[0-9]+)?$")
            self.assertNotIn("pydantic", req.lower())
            self.assertNotIn("fastapi", req.lower())

    def test_dockerfile_non_root_and_binary_wheels_only(self) -> None:
        dockerfile = (ROOT_DIR / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("--only-binary=:all:", dockerfile)
        self.assertIn("COPY --chown=root:root static ./static", dockerfile)
        self.assertIn("USER 10001:10001", dockerfile)
        self.assertIn('VOLUME ["/app/data"]', dockerfile)
        self.assertIn("--no-server-header", dockerfile)
        self.assertIn("--no-access-log", dockerfile)
        self.assertIn("HEALTHCHECK", dockerfile)

    def test_ignore_files_protect_secrets_and_token_data(self) -> None:
        for filename in (".gitignore", ".dockerignore"):
            content = (ROOT_DIR / filename).read_text(encoding="utf-8")
            self.assertIsNotNone(re.search(r"^\.env$", content, flags=re.M))
            self.assertIsNotNone(re.search(r"^secrets\.txt$", content, flags=re.M))
            self.assertIsNotNone(re.search(r"^data/$", content, flags=re.M))

    def test_release_version_and_changelog_consistency(self) -> None:
        version = (ROOT_DIR / "VERSION").read_text(encoding="utf-8").strip()
        self.assertRegex(version, r"^[0-9]+\.[0-9]+\.[0-9]+$")
        changelog = (ROOT_DIR / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertIn(f"## [{version}]", changelog)


if __name__ == "__main__":
    unittest.main()
