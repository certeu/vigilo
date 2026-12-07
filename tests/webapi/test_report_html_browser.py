"""The downloadable HTML report in a real browser: its script keeps the tables' state
across resizes and theme changes, the review filter and keyboard sorting work, links to
filtered-out findings open them, and nothing is loaded from outside the file.

Needs Playwright with Chromium (marked slow, like the other browser tests)."""
from __future__ import annotations

import pytest

from src.webapi import report_html
from src.webapi.report_view import build_report_view
from tests.webapi.test_report_view import SID, _deliverables_with_report

pytestmark = pytest.mark.slow
playwright = pytest.importorskip("playwright.sync_api")


@pytest.fixture()
def page(tmp_path):
    _deliverables_with_report(tmp_path)
    view = build_report_view(str(tmp_path), SID)
    view["findings"][0]["writeup"]["exploit"] += "\n\n![beacon](https://beacon.invalid/b.png)"
    html = tmp_path / "report.html"
    html.write_text(report_html.render(report_html.page_data(view, name="Bookshelf", run_key="run-1")), encoding="utf-8")
    with playwright.sync_playwright() as p:
        try:
            browser = p.chromium.launch()
        except Exception as exc:  # pragma: no cover - environment without a browser
            pytest.skip(f"no Chromium: {exc}")
        pg = browser.new_page(viewport={"width": 1300, "height": 900})
        pg.external = []
        pg.on("request", lambda r: pg.external.append(r.url) if not r.url.startswith(("file:", "data:")) else None)
        pg.errors = []
        pg.on("pageerror", lambda e: pg.errors.append(str(e)))
        pg.goto(html.as_uri())
        yield pg
        browser.close()


def code_table(pg):
    return pg.locator("section#code")


def test_resize_and_theme_keep_the_tables_state(page):
    sev = code_table(page).get_by_label("Severity", exact=True)
    sev.select_option("high")
    row = page.locator("tr#f-VG-002")
    row.click()
    assert row.get_attribute("aria-expanded") == "true"
    page.set_viewport_size({"width": 1300, "height": 840})
    page.wait_for_timeout(400)                       # past the resize debounce
    page.click("#theme")
    page.wait_for_timeout(100)
    assert sev.input_value() == "high"
    assert page.locator("tr#f-VG-002").get_attribute("aria-expanded") == "true"
    assert page.locator("section#code svg").count() >= 3   # charts redrawn
    assert page.errors == []


def test_review_filter_and_keyboard_sorting(page):
    page.get_by_role("checkbox", name="Mark VG-002 as reviewed").check()
    code_table(page).get_by_label("Review status").select_option("no")
    assert code_table(page).locator("tr.row").count() == 0
    code_table(page).get_by_label("Review status").select_option("yes")
    assert code_table(page).locator("tr.row").count() == 1
    header = code_table(page).locator("th button", has_text="Finding")
    header.focus()
    page.keyboard.press("Enter")
    assert code_table(page).locator("th[aria-sort='ascending']").count() == 1


def test_link_to_a_filtered_out_finding_opens_it(page):
    sev = code_table(page).get_by_label("Severity", exact=True)
    sev.select_option("low")
    assert page.locator("tr#f-VG-002").count() == 0
    page.locator("#observations a.fid", has_text="VG-002").first.click()
    assert sev.input_value() == ""
    assert page.locator("tr#f-VG-002").get_attribute("aria-expanded") == "true"


def test_nothing_is_loaded_from_outside(page):
    page.locator("tr#f-VG-002").click()
    page.locator("tr.detail:not([hidden]) button.wu-open").first.click()
    page.wait_for_timeout(300)
    assert page.external == []
