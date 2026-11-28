#!/usr/bin/env python3
"""Generate per-app logo SVGs from Iconify and emit `crates/oafsrv/src/icons.json`.

Iconify sets used (both free, served as plain SVG):

  logos:        full-colour brand logos, the best visual result
  simple-icons: monochrome brand glyphs, CC0, the widest coverage

Usage
-----
    # feed it the app names from the running server
    curl -s http://127.0.0.1:8700/v1/apps \
      | python3 -c 'import sys,json;print("\n".join(a["name"] for a in json.load(sys.stdin)))' \
      | python3 scripts/gen_icons.py

Result: `crates/oafsrv/src/icons.json` maps app name -> inline `<svg ...>` string.
The server exposes it at `/v1/icons` and the console renders it (falling back to
the auto letter avatar when an app has no logo yet).

Re-runs are cheap: everything is fetched from the Iconify API over HTTPS.
Nothing is committed except the generated JSON.
"""

import json
import re
import sys
import urllib.request

# App name (lowercase keyword) -> explicit Iconify id, for names whose slug
# does not exist or maps to something else.
OVERRIDES = {
    "douyin": "logos:tiktok",
    "tiktok": "logos:tiktok",
    "doubao": "simple-icons:bytedance",
    "feishu": "logos:lark",
    "qq": "logos:tencent-qq",
    "qqmusic": "logos:tencent-qq",
    "wechat": "logos:wechat",
    "weixin": "logos:wechat",
    "xiaohongshu": "logos:xiaohongshu",
    "bilibili": "logos:bilibili",
    "iqiyi": "logos:iqiyi",
    "youku": "logos:youku",
    "alipay": "logos:alipay",
    "taobao": "logos:taobao",
    "jd": "logos:jd",
    "neteasemusic": "logos:netease-cloud-music",
    "kuaishou": "logos:kuaishou",
}

OUT_PATH = "crates/oafsrv/src/icons.json"


def candidates(name: str):
    """Yield Iconify ids to try, best first."""
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    if not slug:
        return
    for key, icon_id in OVERRIDES.items():
        if key in slug:
            yield icon_id
            return
    yield f"logos:{slug}"
    yield f"simple-icons:{slug}"


def fetch(icon_id: str):
    url = f"https://api.iconify.design/{icon_id}.svg"
    try:
        with urllib.request.urlopen(url, timeout=10) as resp:
            body = resp.read().decode("utf-8", "replace")
    except Exception:
        return None
    return body if body.lstrip().startswith("<svg") else None


def main() -> int:
    names = [line.strip() for line in sys.stdin if line.strip()]
    if not names:
        print("no app names on stdin", file=sys.stderr)
        return 2

    out = {}
    missed = []
    for name in names:
        for icon_id in candidates(name):
            svg = fetch(icon_id)
            if svg:
                out[name] = svg
                print(f"ok   {name:<28} <- {icon_id}", file=sys.stderr)
                break
        else:
            missed.append(name)
            print(f"MISS {name}", file=sys.stderr)

    with open(OUT_PATH, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=0)
    print(f"wrote {len(out)} icons -> {OUT_PATH}", file=sys.stderr)
    if missed:
        print(
            "add OVERRIDES entries for: " + ", ".join(missed), file=sys.stderr
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
