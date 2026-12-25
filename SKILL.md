---
name: routebark-doctor
description: Read-only network check for a slow link, a site that opens in the browser but not in the terminal, or Claude Code / Codex connection errors. Runs public DNS lookups and anonymous HTTPS probes, then prints manual next steps. Does not read credentials or logs, does not install software, does not change proxy or system settings, and does not send telemetry.
compatibility: Python 3.9+ standard library only. No curl and no third-party packages. Windows 10/11, macOS, and Linux. Run a networked check only after the user agrees.
metadata:
  version: "0.8.9"
---

# RouteBark Doctor (public read-only 0.8.9)

Local read-only check for everyday network and AI-endpoint reachability. Explain the target list, wait for a clear yes, run the script, then show the script's own conclusion. Do not invent measurements.

This file does not ask the agent to report run progress to any platform. The script never phones home.

## 1. Permission and data boundary

| Area | This edition |
|---|---|
| Allowed reads | After the user agrees: in-process `socket.getaddrinfo` for the fixed public hosts below, then one direct anonymous HTTPS request to the address already resolved (TLS SNI and certificate check use the original hostname, proxy environment values are not read or forwarded, TLS key logging is forced off, response bodies are discarded, redirects are not followed). The script only checks whether proxy variable **names** exist (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY` and their lowercase forms). |
| Forbidden reads | Proxy controller passwords, subscription URLs, cookies, tokens, API keys, SSH keys, client configs, client logs, AI session logs, or any other local private file. |
| Forbidden writes | No installs. No changes to system network settings, environment files, proxy apps, TUN, or routing rules. No SSH. No cache, backup, or state file. |
| Where results go | Printed in the local terminal only. The script does not contact `routebark.com` to upload a report, and it does not send usage, errors, or addresses to any third party. |

If the user pastes a subscription URL, password, token, or authenticated proxy URL, tell them to treat it as a credential, stop repeating it, and reset it at the provider. Do not open it and do not write it into a command.

## 2. Say this before any networked run

Stop and wait for an explicit yes ("start", "yes", "可以"):

1. This run only does public DNS and anonymous HTTPS timing. It does not change settings, write files, read secrets, or upload the diagnosis.
2. Hosts for the chosen `--scope`:
   - `domestic`: `www.baidu.com`, `www.qq.com`, `www.taobao.com`
   - `foreign`: `www.google.com`, `github.com`, `www.wikipedia.org`
   - `ai`: `api.anthropic.com`, `claude.ai`, `api.openai.com`, `chatgpt.com`
3. Each host sees one anonymous `HEAD` (or `GET` on Google's `generate_204`). No API key, cookie, or chat text.

Offline target list, zero network: `python3 "SKILL_DIR/scripts/check_readonly.py" --list-targets`

## 3. Commands

Replace `SKILL_DIR` with this file's directory. On Windows use `python` instead of `python3`.

| Situation | Command |
|---|---|
| Slow, flaky, or unspecified | `python3 "SKILL_DIR/scripts/check_readonly.py" --scene general` |
| Google or GitHub will not open | `python3 "SKILL_DIR/scripts/check_readonly.py" --scene foreign` |
| Domestic sites are slow or down | `python3 "SKILL_DIR/scripts/check_readonly.py" --scene domestic` |
| Claude Code, Claude, Codex, or ChatGPT errors | `python3 "SKILL_DIR/scripts/check_readonly.py" --scene ai` |
| AI endpoints only | `python3 "SKILL_DIR/scripts/check_readonly.py" --scope ai --scene ai` |
| Browser works, terminal tools do not | `python3 "SKILL_DIR/scripts/check_readonly.py" --scene terminal` |
| Offline target list | `python3 "SKILL_DIR/scripts/check_readonly.py" --list-targets` |

`--timeout` is 1 to 15 seconds (default 6). It bounds the in-process wait for `getaddrinfo` and each TCP/TLS and socket read. It is not a whole-response budget across many reads, and the C `getaddrinfo` call itself cannot be cancelled from the standard library. Add `--json` if the terminal mangles Chinese. If this shell is a container, WSL, or a remote host, say so. Do not present that result as the user's laptop.

## 4. How to read the output

1. After `检查结束。`, show each group's DNS state, HTTPS state, timing, and the script's manual steps. Do not fill in groups that were not tested.
2. For click-by-click checks (system proxy, TUN, rule mode versus global mode, phone import, or how to compare a subscription, a static exit, and a VPS), read [references/manual-guide.md](references/manual-guide.md) and tell the user what to click. Do not run those changes yourself.
3. Stay inside the read-only boundary. Do not assemble install commands, proxy-config writes, or SSH sessions.

## 5. When the read-only check is not enough

This repository is the public read-only checker. It does not install clients or edit routes.

- Browser egress and connectivity page: `https://routebark.com/network/`
- Full configuration wizard (local reads and writes, preview before each change): `https://routebark.com/doctor/`

Say that the website edition has a higher permission level and that the user decides after reading it.
