"""可重复的浏览器验收；需要 playwright 和本地工作台。"""

from __future__ import annotations

import argparse
from pathlib import Path

from playwright.sync_api import expect, sync_playwright


def main():
    parser = argparse.ArgumentParser(description="工作台浏览器验收（会提交一次审计任务）")
    parser.add_argument("--url", default="http://127.0.0.1:8787")
    parser.add_argument("--repo", required=True, help="授权审计的真实源码仓库或本地 Git 路径")
    parser.add_argument("--output", type=Path, default=Path("/tmp/ohos-console-browser"))
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)
        page = browser.new_page(viewport={"width": 1440, "height": 1050})
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.goto(args.url, wait_until="networkidle")
        expect(page.locator(".stage-node")).to_have_count(8)
        page.get_by_role("button", name="新建审计").click()
        page.locator('[name="repository"]').fill(args.repo)
        page.locator('[name="engine"]').select_option("langgraph")
        page.get_by_role("button", name="开始审计").click()
        expect(page.locator("#task-dialog")).not_to_be_visible()
        expect(page.locator("#stat-progress")).to_have_text("8 / 8", timeout=180_000)
        page.locator('[data-stage="L0"]').click()
        expect(page.locator("#stage-artifacts .artifact-row").first).to_be_visible()
        page.locator("#stage-artifacts .artifact-row").first.click()
        expect(page.locator("#file-content")).to_contain_text('"data"')
        page.locator("#file-dialog .close-dialog").click()
        page.locator('[data-tab="artifacts"]').click()
        expect(page.locator(".file-table")).to_be_visible()
        page.locator("#artifact-search").fill("interfaces")
        expect(page.locator(".file-table tbody tr")).to_have_count(1)
        page.locator("#artifact-search").fill("")
        page.locator('[data-tab="reports"]').click()
        expect(page.locator("#report-body")).to_contain_text("#", timeout=10_000)
        page.locator('[data-tab="findings"]').click()
        expect(page.locator(".finding-group")).to_have_count(3)
        page.locator('[data-tab="process"]').click()
        page.locator('[data-stage="L4"]').click()
        # 此环境没有 CodeQL；无输入应明确标记，不能冒充 PoC 验证成功。
        if page.locator("#stat-findings").inner_text() == "0":
            expect(page.locator("#detail-status")).to_have_text("无输入")
        page.locator('[data-stage="L0"]').click()
        page.screenshot(path=str(args.output / "desktop.png"), full_page=True, animations="disabled")
        page.locator("#theme").click()
        expect(page.locator("html")).to_have_attribute("data-theme", "dark")
        page.screenshot(path=str(args.output / "dark.png"), full_page=True, animations="disabled")
        page.locator("#theme").click()
        page.set_viewport_size({"width": 390, "height": 844})
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        page.screenshot(path=str(args.output / "mobile.png"), full_page=True, animations="disabled")
        page.locator('[data-nav="environment"]').click()
        expect(page.locator("#environment-content")).to_contain_text("codeql")
        page.locator("#environment-dialog .close-dialog").click()
        page.locator("#terminal-button").click()
        expect(page.locator("#file-content")).to_contain_text("[L0]")
        assert not errors, errors
        print(f"浏览器验收通过；截图：{args.output}")
        browser.close()


if __name__ == "__main__":
    main()
