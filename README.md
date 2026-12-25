# routebark-doctor

Read-only DNS and anonymous HTTPS check for the failure mode where the browser opens sites, but Claude Code, Codex, or another terminal agent returns 403, times out, or stalls.

This repository is the public edition of the RouteBark 0.8.9 read-only probe. It is Python 3.9+ standard library only. It does not install software, does not write files, does not read proxy configs or credentials, and does not send telemetry.

The website keeps two different tools on purpose:

- Current egress and connectivity, in the browser: <https://routebark.com/network/>
- Full configuration wizard (install, rules, backup, and restore; it reads and writes local config, and it asks before each change): <https://routebark.com/doctor/>

## Why the public repo is the zero-write build

In December 2026 the agent-skill ecosystem had a supply-chain incident on `skills.sh` (LeaderboardCoup: malicious install scripts, disclosed by JFrog and Snyk). After that, a repository that downloads a binary, runs a setup script, or hides its network calls is the wrong artifact to put on GitHub or in a curated list such as `awesome-claude-code`.

This tree is the opposite shape:

- one script you can read before you run it
- no `curl | sh`, no installer, no postinstall hook
- probes only the hosts listed below
- prints the result locally and exits

If you want RouteBark to change a proxy client for you, use the website wizard. Do not expect this repository to grow that code. The website package (0.8.8) is a separate, higher-privilege tool and is not published here.

## What it checks

Every networked run uses the system resolver, then one direct TLS connection to an address that resolver already returned. The request is anonymous (`HEAD`, or `GET` for Google's generate_204). The script sets SNI to the original hostname, checks the certificate, does not follow redirects, and drops the body. Resolved addresses are not printed.

| Scope | Host | Request |
|---|---|---|
| `domestic` | `www.baidu.com` | `HEAD /` |
| `domestic` | `www.qq.com` | `HEAD /` |
| `domestic` | `www.taobao.com` | `HEAD /` |
| `foreign` | `www.google.com` | `GET /generate_204` |
| `foreign` | `github.com` | `HEAD /` |
| `foreign` | `www.wikipedia.org` | `HEAD /` |
| `ai` | `api.anthropic.com` | `HEAD /` |
| `ai` | `claude.ai` | `HEAD /` |
| `ai` | `api.openai.com` | `HEAD /v1/models` |
| `ai` | `chatgpt.com` | `HEAD /` |

User-Agent is `routebark-doctor/0.8.9`. These hosts can see your source address, the same way any HTTPS client would. RouteBark does not receive a copy.

An HTTP 401 or 403 from an AI gateway means the TCP/TLS path reached the vendor. It does not mean your account was sent anywhere. The script never attaches an API key.

## Privacy

- No account, no cookie, no request body, no diagnostic upload.
- Proxy variables are tested by **name only** (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`, and the lowercase names). Values are not read, printed, or forwarded. The sockets are direct, so a result can differ from a terminal that actually uses those variables.
- `SSLContext.keylog_filename` is set to `None`, so `SSLKEYLOGFILE` cannot make this process write a TLS key log.
- `sys.dont_write_bytecode` is set. The script does not create or edit a config file.
- There is no telemetry flag because there is no telemetry code. Nothing is counted on a RouteBark server when you run it.

The checker does not see TUN routes, QUIC on UDP 443, DoH-versus-system-DNS splits, or a proxy `fallback` group resetting a pinned exit. Those show up as "browser works, CLI does not" and need the manual notes in `references/manual-guide.md` plus the browser check at <https://routebark.com/network/>.

## Run it

Requires Python 3.9 or newer. No `pip install`.

```sh
python3 scripts/check_readonly.py --list-targets
python3 scripts/check_readonly.py
python3 scripts/check_readonly.py --scene terminal
python3 scripts/check_readonly.py --scope ai --scene ai --json
```

`--timeout` is 1–15 seconds (default 6). It bounds the wait around `getaddrinfo` and each socket operation. It is not a full-response deadline, and the operating system's `getaddrinfo` cannot be cancelled from the standard library. On Windows, use `python`.

`--scene` is `general` (default), `foreign`, `domestic`, `ai`, or `terminal`. It only changes the manual suggestions. `--scope` is `all` (default), `domestic`, `foreign`, or `ai`.

The human report ends with the two website links. `--json` includes `full_edition_url`, `network_check_url`, and `readonly_guarantees`.

## Layout

| Path | Role |
|---|---|
| `scripts/check_readonly.py` | The probe. |
| `references/manual-guide.md` | Click-path notes for TUN, rule mode, 401/403/429, and how to compare a subscription, a static exit, and a VPS. The assistant does not apply those changes. |
| `SKILL.md` | Optional agent-skill entry. It tells the agent to ask first and forbids install, config writes, and telemetry. |
| `LICENSE` | MIT, copyright RouteBark Contributors. |

## License

MIT. See [LICENSE](LICENSE). You can vendor the script. There is no copyleft dependency and no third-party IP-intelligence or bot-score feed.

---

# 寻路狗公开只读体检（routebark-doctor）

浏览器能开网页，Claude Code、Codex 或别的终端 Agent 却 403、超时或写到一半断流。这个仓库只回答一件事：从这台机器直连，下面这些公开域名的 DNS 和匿名 HTTPS 通不通、大概多慢。

公开仓库只放 0.8.9 只读探针：Python 3.9+ 标准库，不安装软件，不写文件，不读代理配置和凭据，不上报统计。

需要别的能力时走官网，不要在这个仓库里找安装器：

- 浏览器里看当前出口和连通性：<https://routebark.com/network/>
- 完整配置向导（安装客户端、分流、备份和恢复；会读写本机配置，每一步先给你看预览）：<https://routebark.com/doctor/>

## 为什么公开仓库只用零写入版本

2026 年 12 月，Agent Skill 生态在 `skills.sh` 上发生 LeaderboardCoup 投毒（恶意安装脚本，JFrog 与 Snyk 披露）。这类事件之后，带下载器、安装脚本或隐藏联网的仓库，在 GitHub、`awesome-claude-code`、V2EX、Reddit 上都不该作为默认分发物。

这个目录的形状是：

- 运行前可以通读的单个脚本
- 没有 `curl | sh`，没有安装器，没有 postinstall
- 只访问下面列出的域名
- 结果打在本机终端后退出

要让寻路狗替你改代理客户端，用官网向导。官网 0.8.8 完整版权限更高，不在本仓库发布。

## 探测目标

每次联网先走系统 DNS，再对已经解析出的地址发一条直连 TLS。请求是匿名的（`HEAD`，Google 的 generate_204 用 `GET`）。SNI 和证书校验用原域名，不跟随重定向，丢弃正文，不打印解析出的地址。

| 范围 | 主机 | 请求 |
|---|---|---|
| `domestic` | `www.baidu.com` | `HEAD /` |
| `domestic` | `www.qq.com` | `HEAD /` |
| `domestic` | `www.taobao.com` | `HEAD /` |
| `foreign` | `www.google.com` | `GET /generate_204` |
| `foreign` | `github.com` | `HEAD /` |
| `foreign` | `www.wikipedia.org` | `HEAD /` |
| `ai` | `api.anthropic.com` | `HEAD /` |
| `ai` | `claude.ai` | `HEAD /` |
| `ai` | `api.openai.com` | `HEAD /v1/models` |
| `ai` | `chatgpt.com` | `HEAD /` |

User-Agent 为 `routebark-doctor/0.8.9`。这些站点会看到你的源地址，和任意 HTTPS 客户端一样。寻路狗服务器收不到这份结果。

AI 网关返回 401 或 403，只说明 TCP/TLS 已经到达厂商。脚本不会附带 API Key。

## 隐私

- 无账号、无 Cookie、无请求正文、无诊断上传。
- 代理环境变量只检查**键名是否存在**（`HTTP_PROXY`、`HTTPS_PROXY`、`ALL_PROXY`、`NO_PROXY` 及小写形式）。不读取、不打印、不转发变量值。套接字是直连的，所以结果可以和“终端实际走了代理变量”不一致。
- `SSLContext.keylog_filename` 被设为 `None`，避免 `SSLKEYLOGFILE` 让本进程写下 TLS 密钥日志。
- 设置了 `sys.dont_write_bytecode`。脚本不创建、不修改配置文件。
- 没有遥测开关，因为没有遥测代码。运行它不会在寻路狗服务器上记一次使用。

它看不到 TUN 路由、UDP 443 上的 QUIC、DoH 和系统 DNS 分家，也看不到代理里 `fallback` 组在重载后冲掉你固定的出口。这些都会表现成“浏览器正常、命令行不行”，需要对照 `references/manual-guide.md`，并用 <https://routebark.com/network/> 看浏览器侧出口。

## 用法

需要 Python 3.9 或更高版本。不要 `pip install`。

```sh
python3 scripts/check_readonly.py --list-targets
python3 scripts/check_readonly.py
python3 scripts/check_readonly.py --scene terminal
python3 scripts/check_readonly.py --scope ai --scene ai --json
```

`--timeout` 为 1–15 秒，默认 6 秒。它限制等待 `getaddrinfo` 和单次套接字操作的时间，不是整段 HTTP 正文的总时限。操作系统的 `getaddrinfo` 本身无法用标准库取消。Windows 上把 `python3` 换成 `python`。

`--scene` 取 `general`（默认）、`foreign`、`domestic`、`ai`、`terminal`，只影响手动建议怎么写。`--scope` 取 `all`（默认）、`domestic`、`foreign`、`ai`。

人类可读报告的末尾会给出上面两个官网链接。`--json` 里有 `full_edition_url`、`network_check_url` 和 `readonly_guarantees`。

## 目录

| 路径 | 作用 |
|---|---|
| `scripts/check_readonly.py` | 探针本身。 |
| `references/manual-guide.md` | TUN、规则模式、401/403/429，以及成品订阅、固定出口、VPS 怎么手动对照。助手只口头说明，不替你改。 |
| `SKILL.md` | 可选的 Agent Skill 入口。要求先征得同意，并禁止安装、改配置和上报。 |
| `LICENSE` | MIT，版权归 RouteBark Contributors。 |

## 许可证

MIT，见 [LICENSE](LICENSE)。可以自行拷贝这个脚本。没有传染性 copyleft 依赖，也没有第三方 IP 情报或人机比数据源。
