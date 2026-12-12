"""The browser gets past a Cloudflare challenge, then stealthwright.http reuses its clearance.

    python experiments/http_clearance.py [headed] [URL]

Prints the verdict of curl_cffi alone, of the browser, of a Session sharing the context's cookies
(navigation and fetch), and of a Session with the same headers but without the cookies.
"""
import re, sys, time

from curl_cffi import requests as curl_requests
from stealthwright.http import Session
from stealthwright.sync_api import sync_playwright

headed = "headed" in sys.argv[1:]
URL = next((a for a in sys.argv[1:] if a.startswith("http")), "https://www.scrapingcourse.com/cloudflare-challenge")


def verdict(text):
    if "You bypassed" in text:
        return "PASS"
    return "CHALLENGE" if re.search("Just a moment|challenge-platform|cf-chl", text) else "OTHER"


response = curl_requests.get(URL, impersonate="chrome")
print("curl_cffi alone:", response.status_code, verdict(response.text))
with sync_playwright() as p:
    browser = p.chromium.launch(channel="chrome", headless=not headed)
    context = browser.new_context(no_viewport=True)
    page = context.new_page()
    page.goto(URL)
    for _ in range(30):
        try:
            if "You bypassed" in page.content():
                break
        except Exception:
            pass
        time.sleep(1)
    print("browser:", verdict(page.content()), [c["name"] for c in context.cookies() if c["name"].startswith("cf")])
    with Session(context) as http:
        print("impersonate:", http.impersonate)
        response = http.get(URL)
        print("session, navigation:", response.status_code, verdict(response.text))
        response = http.get(URL, mode="fetch", referer=URL)
        print("session, fetch:", response.status_code, verdict(response.text))
        identity = http.identity
    with Session(identity=identity) as http:
        response = http.get(URL)
        print("session without the cookies:", response.status_code, verdict(response.text))
    browser.close()
