"""Capture and verify the running local product with Chromium DevTools."""

import argparse
import asyncio
import base64
import json
import subprocess
import tempfile
import time
from pathlib import Path
from urllib.request import urlopen

import websockets


async def exercise(url, offline, out, ws_url):
    async with websockets.connect(ws_url, max_size=12_000_000) as socket:
        counter = 0

        async def call(method, **params):
            nonlocal counter
            counter += 1
            await socket.send(
                json.dumps({"id": counter, "method": method, "params": params})
            )
            while True:
                result = json.loads(await socket.recv())
                if result.get("id") == counter:
                    assert "error" not in result, result
                    return result["result"]

        async def evaluate(expression):
            result = await call(
                "Runtime.evaluate", expression=expression, returnByValue=True
            )
            assert "exceptionDetails" not in result, result
            return result["result"].get("value")

        async def wait(expression, seconds=35):
            for _ in range(seconds * 5):
                if await evaluate(expression):
                    return
                await asyncio.sleep(0.2)
            raise AssertionError(expression)

        async def screenshot(name):
            value = await call("Page.captureScreenshot", format="png")
            (out / name).write_bytes(base64.b64decode(value["data"]))

        async def route(fragment, heading):
            await evaluate("location.hash=" + json.dumps(fragment))
            await wait(
                "document.querySelector('#content').innerText.includes("
                + json.dumps(heading)
                + ")"
            )

        async def click(label):
            await evaluate(
                "[...document.querySelectorAll('button')].find(e=>e.textContent==="
                + json.dumps(label)
                + ").click()"
            )

        async def snapshot(number):
            await evaluate(
                "document.getElementById('cutoff').value="
                + json.dumps(str(number))
                + ";document.getElementById('cutoff').dispatchEvent(new Event('change'))"
            )
            await wait(
                "document.querySelector('#context').innerText.includes('cutoff "
                + str(number)
                + "')"
            )

        await call(
            "Emulation.setDeviceMetricsOverride",
            width=1440,
            height=1080,
            deviceScaleFactor=1,
            mobile=False,
        )
        await call("Page.navigate", url=url)
        await wait(
            "document.querySelector('#content')?.innerText.includes('BLOCK_UNDER_MODELED_POLICY')"
        )
        await screenshot("01-command-overview.png")

        await route("prevent", "Approved change catalog")
        await click("Evaluate change")
        await wait(
            "document.querySelector('#content').innerText.includes('BLOCK_UNDER_MODELED_POLICY')"
        )
        await screenshot("02-preventive-change.png")

        await route("graph", "Scoped accepted projection")
        await snapshot(6)
        await click("Read Neo4j projection")
        await wait(
            "document.querySelector('#content').innerText.includes('scoped relationships')"
        )
        await click("Read D004-B history")
        await wait(
            "document.querySelector('#content').innerText.includes('Person 3 proof provenance')"
        )
        await screenshot("03-scope-graph.png")

        await route("history", "Accepted fixture timeline")
        await click("Replay next accepted event")
        await wait(
            "document.querySelector('#content').innerText.includes('before/after decisions')"
        )
        assert await evaluate("document.getElementById('cutoff').value === '7'")

        await route("admission", "Recorded fixture proposals")
        await click("Inspect admission and review receipts")
        await wait(
            "document.querySelector('#content').innerText.includes('ADMITTED_UNDER_POLICY')"
        )
        assert await evaluate(
            "document.querySelector('#content').innerText.includes('INSUFFICIENT_EVIDENCE')"
        )

        await route("portfolio", "Business constraints")
        await snapshot(16)
        await click("Compare options")
        await wait(
            "document.querySelector('#content').innerText.includes('250 synthetic units and 25 modeled minutes')"
        )
        await screenshot("04-defensive-portfolio.png")

        await route("analyst", "Deterministic analyst query")
        await click("Resolve and execute")
        await wait(
            "document.querySelector('#content').innerText.includes('REVIEW_REQUIRED')"
        )
        await screenshot("05-analyst-query.png")

        await route("engineering", "Source-grounded handoff")
        assert await evaluate(
            "document.querySelector('#content').innerText.includes('2670858')"
        )
        await click("Reset demo")
        await wait(
            "location.hash === '#overview' && document.getElementById('cutoff').value === '4'"
        )
        await wait(
            "document.querySelector('#content').innerText.includes('BLOCK_UNDER_MODELED_POLICY')"
        )

        await call("Network.enable")
        await call(
            "Network.emulateNetworkConditions",
            offline=True,
            latency=0,
            downloadThroughput=0,
            uploadThroughput=0,
        )
        await call("Page.navigate", url=offline.as_uri())
        await wait(
            "document.title.includes('Offline release walkthrough') && document.readyState === 'complete'"
        )
        assert await evaluate("performance.getEntriesByType('resource').length === 0")
        await click("Reset presentation")
        await wait("location.hash === '#start'")
        await screenshot("06-offline-fallback.png")
        return {
            "tested_url": url,
            "actual_browser_interactions": 8,
            "live_prevent_status": "BLOCK_UNDER_MODELED_POLICY",
            "live_portfolio": [250, 25],
            "live_analyst_status": "REVIEW_REQUIRED",
            "graph": "SENTINEL and D004-B loaded",
            "client_reset": True,
            "offline_fallback": True,
            "fallback_external_resources": 0,
        }


def main(args):
    args.output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as profile:
        process = subprocess.Popen(
            [
                str(args.chrome),
                "--headless",
                "--no-sandbox",
                "--disable-dev-shm-usage",
                "--no-proxy-server",
                "--remote-debugging-port=0",
                "--disable-background-networking",
                "--user-data-dir=" + profile,
                "about:blank",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            port_file = Path(profile) / "DevToolsActivePort"
            for _ in range(40):
                if port_file.is_file():
                    break
                time.sleep(0.1)
            port = int(port_file.read_text().splitlines()[0])
            with urlopen(f"http://127.0.0.1:{port}/json/list", timeout=2) as response:
                target = json.load(response)[0]["webSocketDebuggerUrl"]
            result = asyncio.run(
                exercise(args.url, args.offline.resolve(), args.output, target)
            )
            print(json.dumps(result, indent=2))
        finally:
            process.terminate()
            process.wait(timeout=5)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("chrome", type=Path)
    cli.add_argument("offline", type=Path)
    cli.add_argument("output", type=Path)
    cli.add_argument("--url", default="http://127.0.0.1:8765/")
    main(cli.parse_args())
