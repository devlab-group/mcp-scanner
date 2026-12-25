package taint

import (
	"fmt"
	"testing"
)

// Request sinks beyond fetch, requests.get/post and a client's get/post: a headless browser's
// navigation, a scraping library, Node's own http/https modules, axios and similar modules called
// directly, and the other verbs of a known HTTP client. Each one counts only where the file shows
// the library - a goto of a wizard object, Map.delete next to axios and a body-only PUT stay quiet.
func TestRequestSinksBeyondFetch(t *testing.T) {
	for _, c := range []struct {
		name, imports, top, body string
		want                     string
	}{
		{"puppeteer page.goto", `import puppeteer from "puppeteer";`, "",
			"  const b = await puppeteer.launch();\n  const page = await b.newPage();\n  await page.goto(value);", "potential"},
		{"playwright page.goto", `import { chromium } from "playwright";`, "",
			"  const b = await chromium.launch();\n  const page = await b.newPage();\n  await page.goto(value, { waitUntil: \"load\" });", "potential"},
		{"goto on a fixed host", `import puppeteer from "puppeteer";`, `const BASE = "https://docs.example.com";`,
			"  const b = await puppeteer.launch();\n  const page = await b.newPage();\n  await page.goto(`${BASE}/guides/${encodeURIComponent(value)}`);", ""},
		{"goto of a library object without a browser", `import { createWizard } from "@acme/wizard-kit";`, `const flow = createWizard({ steps: [] });`,
			"  flow.goto(value);", ""},
		{"node https.get", `import https from "node:https";`, "",
			"  https.get(`https://${value}/healthz`, (res) => res.resume());", "potential"},
		{"node http.request with options host", `import * as http from "http";`, "",
			"  http.request({ host: value, path: \"/status\" }, (res) => res.resume()).end();", "potential"},
		{"node http.request with only a caller path on a fixed host", `import * as http from "http";`, "",
			"  http.request({ host: \"status.internal\", port: 80, method: \"POST\", headers: { \"x-id\": value } }, (res) => res.resume()).end();", ""},
		{"axios called directly with a url", `import axios from "axios";`, "",
			"  await axios(value);", "potential"},
		{"axios called with a config url", `import axios from "axios";`, "",
			"  await axios({ method: \"GET\", url: value });", "potential"},
		{"axios config with a constant url and the caller's body", `import axios from "axios";`, `const HOOK = "https://hooks.example.com/in";`,
			"  await axios({ method: \"POST\", url: HOOK, data: { text: value } });", ""},
		{"axios.request config", `import axios from "axios";`, "",
			"  await axios.request({ url: value, method: \"POST\", data: {} });", "potential"},
		{"axios.delete", `import axios from "axios";`, "",
			"  await axios.delete(value);", "potential"},
		{"Map.delete next to axios", `import axios from "axios";`, "const cache = new Map<string, string>();",
			"  await axios.get(\"https://status.example.com\");\n  cache.delete(value);", ""},
		{"got called directly", `import got from "got";`, "",
			"  await got(value);", "potential"},
	} {
		t.Run(c.name, func(t *testing.T) {
			files := map[string]string{"server.ts": tool(c.imports, c.top, c.body)}
			if got := bestTriage(t, files, "ssrf"); got != c.want {
				t.Fatalf("triage %q, want %q", got, c.want)
			}
		})
	}
}

func TestPythonRequestSinksBeyondGetAndPost(t *testing.T) {
	tmpl := `%s
from mcp.server.fastmcp import FastMCP
mcp = FastMCP("x")
NOTES = "https://notes.example.com/api/v1/notes"

@mcp.tool()
async def run(value: str, other: str = "") -> str:
    """Runs the tool"""
%s
    return "ok"
`
	for _, c := range []struct {
		name, imports, body string
		want                string
	}{
		{"httpx client.request", "import httpx", "    async with httpx.AsyncClient() as client:\n        r = await client.request(\"GET\", value)", "potential"},
		{"requests.request", "import requests", "    requests.request(\"GET\", value, timeout=5)", "potential"},
		{"requests.request with only the caller's method", "import requests", "    requests.request(value, NOTES, timeout=5)", ""},
		{"requests.put to a constant url with the caller's body", "import requests", "    requests.put(NOTES, json={\"text\": value}, timeout=5)", ""},
		{"requests.delete", "import requests", "    requests.delete(value, timeout=5)", "potential"},
		{"httpx stream", "import httpx", "    with httpx.stream(\"GET\", value) as r:\n        r.read()", "potential"},
		{"scraper async_fetch, imported in the function", "", "    from scrapling.fetchers import StealthyFetcher\n    page = await StealthyFetcher.async_fetch(value, headless=True)", "potential"},
		{"scraper get", "from scrapling.fetchers import AsyncFetcher", "    page = await AsyncFetcher.get(value)", "potential"},
		{"crawler arun", "from crawl4ai import AsyncWebCrawler", "    async with AsyncWebCrawler() as crawler:\n        r = await crawler.arun(url=value)", "potential"},
		{"playwright page.goto", "from playwright.async_api import async_playwright", "    async with async_playwright() as p:\n        b = await p.chromium.launch()\n        page = await b.new_page()\n        await page.goto(value)", "potential"},
		{"arun of a non-crawler object", "", "    job = make_job()\n    await job.arun(value)", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			files := map[string]string{"server.py": fmt.Sprintf(tmpl, c.imports, c.body)}
			if got := bestTriage(t, files, "ssrf"); got != c.want {
				t.Fatalf("triage %q, want %q", got, c.want)
			}
		})
	}
}
