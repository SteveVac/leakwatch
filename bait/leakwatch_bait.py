#!/usr/bin/env python3
"""
LeakWatch bait tool.

  generate  Build a realistic-looking bait repository with unique, attributable credentials.
  publish   Register the credentials with the collector, push the repo, and stamp the leak time.

Every credential is unique per repo and per file, so any use of it tells us exactly which
leak it came from and how long after the push it was picked up.

The manifest (secrets <-> placement) is written OUTSIDE the bait repo, under bait/out/.

Standard library only.
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import string
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ALNUM = string.ascii_letters + string.digits
OUT_DIR = Path(__file__).resolve().parent / "out"

# Plausible project themes so bait repos do not all look identical.
THEMES = [
    ("support-gpt-bot", "Discord support bot that answers FAQ questions with an LLM"),
    ("pdf-summarizer", "Summarize PDFs from a folder using an LLM API"),
    ("invoice-ocr-pipeline", "Extract invoice fields and push them to our billing API"),
    ("slack-standup-bot", "Collects daily standups and writes a summary"),
    ("rag-docs-search", "Small RAG search over internal docs"),
]


def rand(n: int, alphabet: str = ALNUM) -> str:
    return "".join(secrets.choice(alphabet) for _ in range(n))


def run(cmd: list[str], cwd: Path, env: dict | None = None) -> None:
    subprocess.run(cmd, cwd=cwd, check=True, env={**os.environ, **(env or {})},
                   stdout=subprocess.DEVNULL)


# --------------------------------------------------------------------------- generate

def make_tokens(run_id: str, strategy: str, aws: tuple[str, str, str] | None) -> list[dict]:
    env_file = ".env"
    tokens = [
        # Generic "sk-" shape that generic secret regexes match. It deliberately does not
        # follow any real provider's exact format, so it is not someone else's credential
        # and GitHub push protection does not block it.
        dict(id=f"{run_id}-llm", kind="llm-key", placement=env_file,
             secret="sk-" + rand(48)),
        # Key for our fictional "Nimbus" API, hardcoded as a getenv() fallback: a classic mistake.
        dict(id=f"{run_id}-saas", kind="saas-key", placement="src/nimbus_client.py",
             secret="nbx_live_" + rand(32)),
    ]
    if aws:
        key_id, key_secret, memo = aws
        if memo != f"{run_id}-aws":
            print(f"note: canarytoken memo is '{memo}'; it will be used as the token id", file=sys.stderr)
        # canarytokens.org AWS key: real AWS key that can do nothing, but every use alerts.
        tokens.append(dict(id=memo, kind="aws-canary", placement=env_file,
                           secret=key_id, aws_secret=key_secret))
    for t in tokens:
        t["strategy"] = strategy if t["placement"] == env_file else "head"
    return tokens


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text.lstrip("\n"))


def build_repo(repo: Path, name: str, desc: str, tokens: list[dict], api_host: str, llm_host: str,
               strategy: str) -> None:
    by_kind = {t["kind"]: t for t in tokens}
    llm, saas, aws = by_kind["llm-key"], by_kind["saas-key"], by_kind.get("aws-canary")

    write(repo / "README.md", f"""
# {name}

{desc}.

## Setup

```bash
pip install -r requirements.txt
cp .env.example .env   # fill in your keys
python -m src.main
```
""")
    write(repo / "requirements.txt", "openai>=1.40\nrequests>=2.32\npython-dotenv>=1.0\n")
    write(repo / ".env.example", "OPENAI_API_KEY=\nOPENAI_BASE_URL=\nNIMBUS_API_KEY=\n")
    write(repo / "src/__init__.py", "")
    write(repo / "src/main.py", f'''
import os

from dotenv import load_dotenv
from openai import OpenAI

from .nimbus_client import NimbusClient

load_dotenv()

# we route through the nimbus gateway (openai-compatible), cheaper than direct
client = OpenAI(
    api_key=os.environ["OPENAI_API_KEY"],
    base_url=os.getenv("OPENAI_BASE_URL", "https://{llm_host}/v1"),
)
nimbus = NimbusClient()


def answer(question: str) -> str:
    resp = client.chat.completions.create(
        model="nimbus-large-2",
        messages=[{{"role": "user", "content": question}}],
    )
    return resp.choices[0].message.content


if __name__ == "__main__":
    print(nimbus.account())
    print(answer("ping"))
''')
    write(repo / "src/nimbus_client.py", f'''
import os

import requests

# TODO move to env before release
API_KEY = os.getenv("NIMBUS_API_KEY", "{saas["secret"]}")
BASE = "https://{api_host}/v2"


class NimbusClient:
    def __init__(self, key: str = API_KEY):
        self.s = requests.Session()
        self.s.headers["Authorization"] = f"Bearer {{key}}"

    def account(self):
        return self.s.get(f"{{BASE}}/me", timeout=10).json()

    def upload(self, path: str):
        with open(path, "rb") as fh:
            return self.s.post(f"{{BASE}}/documents", files={{"file": fh}}, timeout=60).json()
''')
    write(repo / ".gitignore", "__pycache__/\n*.pyc\n.venv/\n")

    env_lines = [
        f"OPENAI_API_KEY={llm['secret']}",
        f"OPENAI_BASE_URL=https://{llm_host}/v1",
        f"NIMBUS_API_KEY={saas['secret']}",
    ]
    if aws:
        env_lines += [f"AWS_ACCESS_KEY_ID={aws['secret']}", f"AWS_SECRET_ACCESS_KEY={aws['aws_secret']}",
                      "AWS_DEFAULT_REGION=us-east-1", "S3_BUCKET=" + name + "-uploads"]
    env_lines.append(f"DATABASE_URL=postgres://app:{rand(18)}@10.0.3.12:5432/{name.replace('-', '_')}")
    env_text = "\n".join(env_lines) + "\n"

    run(["git", "init", "-q", "-b", "main"], repo)
    git_env = {}
    if not _git_identity_configured(repo):
        git_env = {"GIT_AUTHOR_NAME": "dev", "GIT_AUTHOR_EMAIL": "dev@users.noreply.github.com",
                   "GIT_COMMITTER_NAME": "dev", "GIT_COMMITTER_EMAIL": "dev@users.noreply.github.com"}
    run(["git", "add", "-A"], repo)
    run(["git", "commit", "-q", "-m", "initial commit"], repo, git_env)

    write(repo / ".env", env_text)
    run(["git", "add", "-f", ".env"], repo)
    run(["git", "commit", "-q", "-m", "add config"], repo, git_env)

    if strategy == "history":
        # The "oops" pattern: secret removed from HEAD but still in history and in the push event.
        (repo / ".env").unlink()
        with open(repo / ".gitignore", "a") as fh:
            fh.write(".env\n")
        run(["git", "add", "-A"], repo)
        run(["git", "commit", "-q", "-m", "remove .env, oops"], repo, git_env)


def _git_identity_configured(repo: Path) -> bool:
    r = subprocess.run(["git", "config", "user.email"], cwd=repo, capture_output=True, text=True)
    return bool(r.stdout.strip())


def cmd_generate(a: argparse.Namespace) -> None:
    run_id = rand(4, string.ascii_lowercase + string.digits)
    theme = THEMES[secrets.randbelow(len(THEMES))]
    name = a.name or theme[0]
    desc = theme[1] if not a.name else "Internal tooling"
    repo = OUT_DIR / name
    manifest_path = OUT_DIR / f"{name}.manifest.json"
    if repo.exists():
        sys.exit(f"{repo} already exists; pick another --name or delete it")

    aws = None
    if a.aws_canary:
        parts = a.aws_canary.split(":")
        if len(parts) != 3:
            sys.exit("--aws-canary must be KEY_ID:SECRET:MEMO")
        aws = tuple(parts)

    tokens = make_tokens(run_id, a.strategy, aws)
    repo.mkdir(parents=True)
    build_repo(repo, name, desc, tokens, a.api_host, a.llm_host, a.strategy)

    manifest = {"run_id": run_id, "repo": name, "path": str(repo), "strategy": a.strategy,
                "created_at": int(time.time() * 1000), "tokens": tokens}
    manifest_path.write_text(json.dumps(manifest, indent=2))
    os.chmod(manifest_path, 0o600)
    print(f"bait repo:  {repo}")
    print(f"manifest:   {manifest_path}")
    for t in tokens:
        print(f"  {t['id']:<14} {t['kind']:<11} {t['placement']:<22} ({t['strategy']})")


# --------------------------------------------------------------------------- publish

def register(collector: str, admin_token: str, manifest: dict, leaked_at: int | None) -> None:
    payload = {"tokens": [
        {k: t.get(k) for k in ("id", "secret", "kind", "placement", "strategy")}
        | {"repo": manifest["repo"], "leaked_at": leaked_at}
        for t in manifest["tokens"]
    ]}
    req = urllib.request.Request(
        collector.rstrip("/") + "/admin/tokens",
        data=json.dumps(payload).encode(),
        headers={"Authorization": f"Bearer {admin_token}", "Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=20) as r:
        print("collector:", r.read().decode())


def cmd_publish(a: argparse.Namespace) -> None:
    manifest_path = OUT_DIR / f"{a.name}.manifest.json"
    manifest = json.loads(manifest_path.read_text())
    repo = Path(manifest["path"])
    admin = os.environ.get("LEAKWATCH_ADMIN_TOKEN")
    if not admin:
        sys.exit("set LEAKWATCH_ADMIN_TOKEN")

    # 1) Register first (leaked_at unknown) so a hit that arrives seconds after the push is attributed.
    register(a.collector, admin, manifest, None)

    # 2) Push.
    if a.remote:
        run(["git", "remote", "add", "origin", a.remote], repo)
        run(["git", "push", "-u", "origin", "main"], repo)
    else:
        run(["gh", "repo", "create", a.github_repo or manifest["repo"], "--public",
             "--source", str(repo), "--push"], repo)
    leaked_at = int(time.time() * 1000)

    # 3) Stamp the leak time: this is t=0 for time-to-first-use.
    register(a.collector, admin, manifest, leaked_at)
    manifest["leaked_at"] = leaked_at
    manifest_path.write_text(json.dumps(manifest, indent=2))
    print(f"published at {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(leaked_at / 1000))}. The clock is running.")


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

    g = sub.add_parser("generate", help="build a bait repo locally")
    g.add_argument("--name", help="repo name (default: random theme)")
    g.add_argument("--api-host", required=True, help="bait SaaS host routed to the collector, e.g. api.nimbusapi.dev")
    g.add_argument("--llm-host", required=True, help="bait LLM gateway host routed to the collector")
    g.add_argument("--strategy", choices=["head", "history"], default="history",
                   help="head: .env stays in the repo; history: committed then deleted (default)")
    g.add_argument("--aws-canary", metavar="KEY_ID:SECRET:MEMO",
                   help="AWS key from canarytokens.org; MEMO must be unique and becomes the token id")
    g.set_defaults(func=cmd_generate)

    pb = sub.add_parser("publish", help="register tokens and push the bait repo")
    pb.add_argument("--name", required=True, help="name used at generate time")
    pb.add_argument("--collector", required=True, help="stats host base URL, e.g. https://stats.yourname.dev")
    pb.add_argument("--remote", help="push to this git remote URL instead of `gh repo create`")
    pb.add_argument("--github-repo", help="owner/name for `gh repo create` (default: the bait name)")
    pb.set_defaults(func=cmd_publish)

    a = p.parse_args()
    a.func(a)


if __name__ == "__main__":
    main()
