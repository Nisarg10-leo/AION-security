"""Exercise the live Command Center in Chromium and capture real screenshots."""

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


async def exercise(target, url, output):
    async with websockets.connect(target, max_size=8_000_000) as ws:
        call_id = 0

        async def call(method, **params):
            nonlocal call_id
            call_id += 1
            await ws.send(
                json.dumps({"id": call_id, "method": method, "params": params})
            )
            while True:
                value = json.loads(await ws.recv())
                if value.get("id") == call_id:
                    assert "error" not in value, value
                    return value["result"]

        async def js(expression):
            result = await call(
                "Runtime.evaluate", expression=expression, returnByValue=True
            )
            assert "exceptionDetails" not in result, result
            return result["result"].get("value")

        async def wait(expression):
            for _ in range(175):
                if await js(expression):
                    return
                await asyncio.sleep(0.2)
            raise AssertionError(expression)

        async def click(id):
            await js("document.getElementById(" + json.dumps(id) + ").click()")

        async def image(name):
            image = await call(
                "Page.captureScreenshot", format="png", captureBeyondViewport=False
            )
            (output / name).write_bytes(base64.b64decode(image["data"]))

        await call(
            "Emulation.setDeviceMetricsOverride",
            width=1400,
            height=1040,
            deviceScaleFactor=1,
            mobile=False,
        )
        await call("Page.navigate", url=url)
        await wait(
            "document.querySelector('#inventory')?.innerText.includes('CVE-2023-32681')"
        )
        await wait("document.querySelector('#stage').innerText.includes('T1')")
        await click("simulate")
        await wait(
            "document.querySelector('#guardrail').innerText.includes('BLOCK_UNDER_MODELED_POLICY')"
        )
        await wait("document.querySelector('#broken').innerText === '2'")
        assert await js("document.querySelector('#delta').innerText === '0'")
        await js("scrollTo(0,0)")
        await image("01-control-evaluation.png")

        await click("review")
        await wait(
            "document.querySelector('#proposal-rows').innerText.includes('STRUCTURE REJECTED')"
        )
        await click("patch")
        await wait(
            "document.querySelector('#patch-rows').innerText.includes('JOINT PATCH REVIEW REQUIRED')"
        )
        await click("optimize")
        await wait(
            "document.querySelector('#option-rows').innerText.includes('OPT-D · 220 cost units · 30 modeled minutes')"
        )
        await js("document.getElementById('mitigation').scrollIntoView({block:'end'})")
        await image("02-provenance-and-remediation.png")
        await js("document.getElementById('budget').value='2'")
        await click("optimize")
        await wait(
            "document.querySelector('#option-rows').innerText.includes('NO FEASIBLE OPTION')"
        )
        await click("reset")
        await wait(
            "document.querySelector('#stage').innerText.includes('T1') && document.querySelector('#guardrail').hidden"
        )
    return {
        "status": "PASS",
        "url": url,
        "verified": [
            "inventory",
            "control change",
            "proposal gate",
            "patch review",
            "OPT-D",
            "infeasible budget",
            "reset",
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("chrome", type=Path)
    parser.add_argument("--url", default="http://127.0.0.1:8000/")
    parser.add_argument(
        "--output", type=Path, default=Path("verification/three-phase-screenshots")
    )
    args = parser.parse_args()
    args.output.mkdir(exist_ok=True, parents=True)
    with tempfile.TemporaryDirectory() as profile:
        child = subprocess.Popen(
            [
                str(args.chrome),
                "--headless",
                "--no-sandbox",
                "--disable-dev-shm-usage",
                "--no-proxy-server",
                "--disable-background-networking",
                "--remote-debugging-port=0",
                "--user-data-dir=" + profile,
                "about:blank",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            port_file = Path(profile) / "DevToolsActivePort"
            for _ in range(60):
                if port_file.is_file():
                    break
                time.sleep(0.1)
            port = int(port_file.read_text().splitlines()[0])
            with urlopen(f"http://127.0.0.1:{port}/json/list", timeout=2) as response:
                targets = json.load(response)
            socket = next(
                item["webSocketDebuggerUrl"]
                for item in targets
                if item["type"] == "page"
            )
            result = asyncio.run(exercise(socket, args.url, args.output))
            print(json.dumps(result, indent=2))
        finally:
            child.terminate()
            child.wait(timeout=8)


if __name__ == "__main__":
    main()
