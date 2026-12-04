#!/usr/bin/env python3
"""Adaptive discovery for authorized HTTP(S) test targets."""
import argparse
import concurrent.futures
import csv
import hashlib
import json
import re
import time
from collections import Counter, deque
from pathlib import Path
from urllib.parse import urljoin, urlsplit, urlunsplit, unquote

import requests
from bs4 import BeautifulSoup, Comment
from playwright.sync_api import sync_playwright

ASSETS = {'.js','.css','.ico','.png','.jpg','.jpeg','.gif','.svg','.webp','.woff','.woff2','.ttf','.map','.pdf','.mp4','.webm','.json'}
COMMON = {'the','and','for','with','from','this','that','your','you','are','not','have','was','www','http','https','com','org','html','css','javascript','true','false','undefined','null'}
HEADERS = {'User-Agent': 'AdaptiveLabDiscovery/3.0 (authorized testing)'}

def normalize(url, base):
    absolute = urljoin(base, url)
    parts = urlsplit(absolute)
    if parts.scheme not in ('http','https') or not parts.hostname:
        return None
    if (parts.scheme, parts.hostname, parts.port) != (urlsplit(base).scheme, urlsplit(base).hostname, urlsplit(base).port):
        return None
    return urlunsplit((parts.scheme, parts.netloc, parts.path or '/', parts.query, ''))

def is_asset(url):
    return Path(urlsplit(url).path.lower()).suffix in ASSETS

def words(value):
    return [w.lower() for w in re.findall(r'[A-Za-z][A-Za-z0-9_-]{2,40}', unquote(str(value)))
            if w.lower() not in COMMON]

def extract(html, page_url, origin):
    soup = BeautifulSoup(html, 'html.parser')
    links, keywords = set(), Counter()
    for tag in soup(['script','style','noscript']):
        tag.decompose()
    for tag in soup.find_all(['title','h1','h2','h3','h4','h5','h6','nav','header','a','button','label']):
        keywords.update(words(tag.get_text(' ', strip=True)))
    for comment in soup.find_all(string=lambda x: isinstance(x, Comment)):
        keywords.update(words(comment))
    for tag in soup.find_all(True):
        for attr in ('href','action','formaction','data-href','data-url','routerlink','ng-reflect-router-link'):
            value = tag.get(attr)
            if not isinstance(value, str) or not value.strip() or value.startswith(('javascript:','mailto:','tel:')):
                continue
            link = normalize(value, page_url)
            if link and not is_asset(link):
                links.add(link)
            keywords.update(words(urlsplit(value).path))
        for attr in ('id','name','placeholder','aria-label','alt'):
            if tag.get(attr):
                keywords.update(words(tag.get(attr)))
    return links, keywords

def candidates_from(keywords, origin, limit):
    paths = []
    seen = set()
    for word, _ in keywords.most_common():
        if len(word) < 3 or len(word) > 32:
            continue
        for path in (word, word + '.html', word + '.php'):
            if path not in seen:
                seen.add(path)
                paths.append(origin.rstrip('/') + '/' + path)
                if len(paths) >= limit:
                    return paths
    return paths

def fingerprint(response):
    return (response.status_code, response.headers.get('content-type','').split(';')[0].lower(),
            hashlib.sha256(response.content).hexdigest(), len(response.content))

def fetch(session, url, timeout):
    try:
        r = session.get(url, timeout=timeout, allow_redirects=False)
        return r, None
    except requests.RequestException as exc:
        return None, str(exc)

def scan_one(url, timeout, baseline):
    with requests.Session() as session:
        session.headers.update(HEADERS)
        r, error = fetch(session, url, timeout)
    if error:
        return {'url':url,'status':'','bytes':0,'classification':'error','detail':error}
    mime = r.headers.get('content-type','').split(';')[0].lower()
    if fingerprint(r) == baseline:
        category = 'spa_fallback'
    elif r.status_code in (301,302,303,307,308):
        category = 'redirect_review'
    elif r.status_code in (401,403):
        category = 'restricted_review'
    elif r.status_code == 404:
        category = 'not_found'
    elif 200 <= r.status_code < 300 and mime in ('text/html','application/xhtml+xml'):
        category = 'html_review'
    elif 200 <= r.status_code < 300:
        category = 'non_html_review'
    else:
        category = 'other'
    return {'url':url,'status':r.status_code,'bytes':len(r.content),
            'classification':category,'detail':mime}

def main():
    p = argparse.ArgumentParser(description='Adaptive discovery for authorized HTTP(S) targets')
    p.add_argument('--url', required=True)
    p.add_argument('--authorized', action='store_true', help='Confirm authorization to scan the supplied target')
    p.add_argument('--browser', action='store_true', help='Use Chromium to render JavaScript')
    p.add_argument('--max-pages', type=int, default=30)
    p.add_argument('--max-requests', type=int, default=500)
    p.add_argument('--rounds', type=int, default=3)
    p.add_argument('--concurrency', type=int, default=3)
    p.add_argument('--delay', type=float, default=0.5)
    p.add_argument('--timeout', type=float, default=12)
    p.add_argument('--output-dir', default='results-v3')
    args = p.parse_args()
    if not (1 <= args.max_pages <= 200 and 1 <= args.max_requests <= 5000 and
            1 <= args.rounds <= 10 and 1 <= args.concurrency <= 5 and args.delay >= 0.2):
        p.error('Limits: pages 1-200, requests 1-5000, rounds 1-10, concurrency 1-5, delay >= 0.2')
    parsed = urlsplit(args.url)
    if parsed.scheme not in ('http','https') or not parsed.hostname or parsed.username or parsed.password:
        p.error('Target must be a valid HTTP(S) URL without embedded credentials')
    if not args.authorized:
        p.error('Use --authorized only when you have permission to crawl and enumerate this target')
    origin = f'{parsed.scheme}://{parsed.netloc}'
    start = normalize(args.url, origin)
    output = Path(args.output_dir)
    output.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    queue = deque([start])
    queued = {start}
    crawled = set()
    observed = set()
    browser_routes = set()
    keywords = Counter()
    tested = set()
    records = []
    discovered_html = 0
    session = requests.Session()
    session.headers.update(HEADERS)
    # Disable proxy environment configuration and prevent cross-origin redirects.
    session.trust_env = False
    baseline_url = origin + '/unlikely-adaptive-path-9f28e1c7'
    baseline_response, error = fetch(session, baseline_url, args.timeout)
    if error:
        p.error(f'Could not reach lab target: {error}')
    baseline = fingerprint(baseline_response)
    print(f'[baseline] {baseline[0]} {baseline[1]} {baseline[3]} bytes')

    def enqueue(url):
        if url and url not in queued and not is_asset(url):
            queued.add(url)
            queue.append(url)

    def visit_page(url, browser_page=None):
        nonlocal discovered_html
        if url in crawled or len(crawled) >= args.max_pages or is_asset(url):
            return
        crawled.add(url)
        try:
            if browser_page is not None:
                response = browser_page.goto(url, wait_until='domcontentloaded', timeout=int(args.timeout * 1000))
                browser_page.wait_for_timeout(1200)
                if normalize(browser_page.url, origin) is None:
                    print(f'[out-of-scope-redirect] {url} -> {browser_page.url}')
                    return
                status = response.status if response else 0
                html = browser_page.content()
                for link in browser_page.locator('a[href], [routerlink], [ng-reflect-router-link]').all():
                    for attribute in ('href','routerlink','ng-reflect-router-link'):
                        try:
                            value = link.get_attribute(attribute, timeout=1000)
                        except Exception:
                            value = None
                        if value:
                            route = normalize(value, browser_page.url)
                            if route and not is_asset(route):
                                browser_routes.add(route)
                                enqueue(route)
            else:
                response, err = fetch(session, url, args.timeout)
                if err:
                    print(f'[crawl-error] {url}: {err}')
                    return
                status = response.status_code
                if 'html' not in response.headers.get('content-type','').lower():
                    return
                html = response.text
            links, terms = extract(html, url, origin)
            keywords.update(terms)
            for link in links:
                enqueue(link)
            print(f'[{"browser" if browser_page else "crawl"}] {status} {url} ({len(links)} links)')
            if url != start:
                discovered_html += 1
        except Exception as exc:
            print(f'[crawl-error] {url}: {exc}')

    def on_request(request):
        url = normalize(request.url, origin)
        if url and request.resource_type in ('xhr','fetch'):
            observed.add(url)

    with sync_playwright() as playwright:
        browser = None
        page = None
        try:
            if args.browser:
                browser = playwright.chromium.launch(headless=True)
                context = browser.new_context(ignore_https_errors=False)
                # Block cross-origin navigation and browser subresource requests.
                def route_guard(route):
                    if normalize(route.request.url, origin) is None:
                        route.abort()
                    else:
                        route.continue_()
                context.route('**/*', route_guard)
                page = context.new_page()
                page.on('request', on_request)
            for round_no in range(1, args.rounds + 1):
                while queue and len(crawled) < args.max_pages:
                    url = queue.popleft()
                    visit_page(url, page)
                    time.sleep(args.delay)
                remaining = args.max_requests - len(records)
                if remaining <= 0:
                    break
                pool = [u for u in candidates_from(keywords, origin, args.max_requests * 3)
                        if u not in tested and u not in crawled and u not in observed and not is_asset(u)]
                pool = pool[:remaining]
                print(f'[round {round_no}] {len(pool)} candidates, {remaining} request budget left')
                if not pool:
                    break
                # Requests are capped at five concurrent workers and sent only to the lab origin.
                with concurrent.futures.ThreadPoolExecutor(max_workers=args.concurrency) as executor:
                    for url, record in zip(pool, executor.map(lambda u: scan_one(u, args.timeout, baseline), pool)):
                        tested.add(url)
                        records.append(record)
                        if record['classification'] == 'html_review':
                            enqueue(url)
                        time.sleep(args.delay)
                if not queue:
                    print('No new HTML pages; stopping feedback loop')
                    break
        finally:
            if browser:
                browser.close()
            session.close()

    (output / 'adaptive_wordlist.txt').write_text('\n'.join(urlsplit(u).path.lstrip('/') for u in
        candidates_from(keywords, origin, args.max_requests * 3)) + '\n', encoding='utf-8')
    (output / 'browser_routes.txt').write_text('\n'.join(sorted(browser_routes)) + '\n', encoding='utf-8')
    (output / 'observed_api_requests.txt').write_text('\n'.join(sorted(observed)) + '\n', encoding='utf-8')
    (output / 'crawled_pages.txt').write_text('\n'.join(sorted(crawled)) + '\n', encoding='utf-8')
    with (output / 'requests.csv').open('w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=['url','status','bytes','classification','detail'])
        writer.writeheader()
        writer.writerows(records)
    summary = {
        'target_origin':origin,
        'authorization_confirmed':args.authorized,
        'browser_enabled':args.browser,
        'crawled_pages':len(crawled),
        'browser_routes':len(browser_routes),
        'observed_api_urls':len(observed),
        'unique_keywords':len(keywords),
        'enumeration_requests':len(records),
        'classification_counts':dict(Counter(r['classification'] for r in records)),
        'new_html_pages_visited':discovered_html,
        'runtime_seconds':round(time.monotonic()-started,3),
        'baseline_status_and_size':[baseline[0],baseline[3]],
        'note':'Browser asset requests and baseline are excluded from enumeration counts; findings need validation.'
    }
    (output / 'summary.json').write_text(json.dumps(summary, indent=2), encoding='utf-8')
    print(json.dumps(summary, indent=2))

if __name__ == '__main__':
    main()
