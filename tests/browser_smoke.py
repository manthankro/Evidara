"""Optional browser QA: python tests/browser_smoke.py [--base-url URL].

Requires Playwright and Chromium. API responses are synthetic; no site is scanned.
"""

import argparse
import json
from datetime import UTC, datetime, timedelta

from playwright.sync_api import expect, sync_playwright


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--base-url', default='http://127.0.0.1:8002')
    parser.add_argument('--chromium', default='/usr/bin/chromium')
    args = parser.parse_args()
    now = datetime.now(UTC)
    report = {'id': '00000000-0000-4000-8000-000000000001', 'domain': 'example.com',
              'created_at': now.isoformat(), 'expires_at': (now + timedelta(days=90)).isoformat(),
              'elapsed_ms': 1, 'score': 100, 'grade': 'A', 'findings': []}
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path=args.chromium, args=['--no-sandbox'])
        page = browser.new_page(reduced_motion='reduce')
        errors = []
        page.on('pageerror', lambda error: errors.append(str(error)))
        pending = []
        page.route('**/api/scans', lambda route: pending.append(route))
        page.goto(args.base_url)
        page.locator('#site-url').fill('https://example.com')
        page.locator('#submit-button').click()
        assert not pending, 'Browser must require consent'
        page.locator('#consent').check()
        page.locator('#submit-button').click()
        expect(page.locator('#submit-button')).to_be_disabled()
        page.wait_for_function("document.querySelector('#submit-button').disabled")
        # The route callback runs when Playwright next processes browser events.
        page.wait_for_timeout(50)
        assert pending
        pending.pop().fulfill(json=report)
        expect(page.locator('.empty-state')).to_be_visible()
        expect(page.locator('#submit-button')).to_be_enabled()
        expect(page.locator('#pdf-link')).to_have_attribute('href', f"/api/scans/{report['id']}/export.pdf")
        report['findings'] = [
            {'check_id': 'dns_lookup_incomplete', 'severity': 'info', 'title': '<img src=x onerror=alert(1)>',
             'explanation': 'Synthetic unavailable DNS result.', 'fix': 'Retry.', 'owner': 'Developer', 'confidence': 'low'},
            {'check_id': 'fixture', 'severity': 'high', 'title': 'Synthetic high finding',
             'explanation': 'Fixture only.', 'fix': 'Review.', 'owner': 'Developer', 'confidence': 'high'},
        ]
        page.locator('#submit-button').click()
        page.wait_for_timeout(50)
        pending.pop().fulfill(json=report)
        expect(page.locator('#coverage-note')).to_contain_text('Partial results')
        expect(page.locator('#grade-label')).to_contain_text('Provisional')
        expect(page.locator('#findings img')).to_have_count(0)
        expect(page.locator('.finding h4').first).to_have_text('<img src=x onerror=alert(1)>')
        page.locator('#severity-filter').select_option('high')
        expect(page.locator('.finding:visible')).to_have_count(1)
        page.emulate_media(media='print')
        expect(page.locator('.finding:visible')).to_have_count(2)
        page.emulate_media(media='screen')
        for width in (320, 768, 1280):
            page.set_viewport_size({'width': width, 'height': 900})
            assert page.evaluate('document.documentElement.scrollWidth <= window.innerWidth'), str(page.evaluate("Array.from(document.querySelectorAll('body *')).filter(el => el.getBoundingClientRect().right > window.innerWidth).map(el => [el.tagName, el.className, el.getBoundingClientRect().right]).slice(0,15)"))
        page.locator('#severity-filter').focus()
        expect(page.locator('#severity-filter')).to_be_focused()
        page.locator('#submit-button').click()
        page.wait_for_timeout(50)
        pending.pop().fulfill(status=429, content_type='application/json', body=json.dumps({'detail': 'Scan limit reached.'}))
        expect(page.locator('#form-message')).to_have_text('Scan limit reached.')
        expect(page.locator('#submit-button')).to_be_enabled()
        page.route('**/api/scans/missing', lambda route: route.fulfill(status=404, json={'detail': 'Report not found.'}))
        page.goto(args.base_url + '/#report=missing')
        expect(page.locator('#report-error')).to_be_visible()
        assert not errors, errors
        browser.close()
    print('Browser QA passed: consent, loading, empty, partial, XSS escaping, PDF link, filtering, print, responsive widths, focus, rate-limit recovery, missing report.')


if __name__ == '__main__':
    main()
