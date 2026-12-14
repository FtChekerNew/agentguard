"""Detection rules for insecure MCP server configs and supply-chain risks (AG201-AG211)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from agentguard.discovery import is_mcp_config_file
from agentguard.models import Category, Finding, RuleMeta, Severity

RULES: tuple[RuleMeta, ...] = (
    RuleMeta(
        rule_id="AG201",
        title="Remote script piped directly to shell",
        description=(
            "Detects `curl | sh`, `wget | bash`, or `irm | iex` remote execution patterns "
            "in MCP configs, skills, or agent instructions."
        ),
        severity=Severity.CRITICAL,
        category=Category.MCP_CONFIG,
        cwe="CWE-78",
        owasp_llm="LLM05:2025",
        remediation=(
            "Download verified artifacts with checksum/signature checks "
            "instead of piping remote scripts to a shell."
        ),
    ),
    RuleMeta(
        rule_id="AG202",
        title="Unpinned package runner in MCP server config",
        description=(
            "Detects MCP server entries using `npx -y <pkg>`, `uvx <pkg>`, or `bunx <pkg>` "
            "without pinning an explicit package version, exposing the host to supply-chain risks."
        ),
        severity=Severity.MEDIUM,
        category=Category.MCP_CONFIG,
        cwe="CWE-829",
        owasp_llm="LLM03:2025",
        remediation="Pin the exact package version (e.g., `@scope/pkg@1.2.3` or `pkg==1.2.3`).",
    ),
    RuleMeta(
        rule_id="AG203",
        title="Raw shell interpreter execution in MCP server command",
        description=(
            "Detects MCP server configurations invoking a shell interpreter (`sh -c`, `bash -c`, "
            "`cmd /c`, `powershell -Command`) directly, increasing command-injection risk."
        ),
        severity=Severity.HIGH,
        category=Category.MCP_CONFIG,
        cwe="CWE-78",
        owasp_llm="LLM06:2025",
        remediation=(
            "Invoke the target binary directly with structured `args` "
            "instead of a shell wrapper."
        ),
    ),
    RuleMeta(
        rule_id="AG204",
        title="Insecure unencrypted HTTP remote MCP endpoint",
        description=(
            "Detects remote MCP server URLs using plaintext `http://` for non-localhost hosts, "
            "exposing tokens and tool payloads to MITM interception."
        ),
        severity=Severity.HIGH,
        category=Category.MCP_CONFIG,
        cwe="CWE-319",
        owasp_llm="LLM03:2025",
        remediation="Switch remote MCP server endpoints to `https://` with TLS verification.",
    ),
    RuleMeta(
        rule_id="AG205",
        title="Overly broad filesystem root granted to MCP server",
        description=(
            "Detects MCP server arguments granting access to root directories "
            "(`/`, `C:\\`, `~`, `$HOME`), violating least privilege."
        ),
        severity=Severity.HIGH,
        category=Category.MCP_CONFIG,
        cwe="CWE-732",
        owasp_llm="LLM06:2025",
        remediation=(
            "Scope MCP filesystem access strictly to the specific project directory required."
        ),
    ),
    RuleMeta(
        rule_id="AG206",
        title="Hardcoded credential inside MCP server `env` block",
        description=(
            "Detects literal secret values stored directly inside an MCP server's `env` mapping "
            "instead of environment variable references."
        ),
        severity=Severity.CRITICAL,
        category=Category.MCP_CONFIG,
        cwe="CWE-798",
        owasp_llm="LLM02:2025",
        remediation=(
            "Replace literal secrets with env references (e.g. `${API_KEY}`) "
            "or a secret manager."
        ),
    ),
    RuleMeta(
        rule_id="AG207",
        title="Dangerous runtime loader environment variable in MCP config",
        description=(
            "Detects MCP server `env` entries setting code-injection variables such as "
            "`LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `NODE_OPTIONS`, or `PYTHONSTARTUP`."
        ),
        severity=Severity.CRITICAL,
        category=Category.MCP_CONFIG,
        cwe="CWE-426",
        owasp_llm="LLM05:2025",
        remediation=(
            "Remove dynamic loader / startup injection variables from MCP server `env` blocks."
        ),
    ),
    RuleMeta(
        rule_id="AG208",
        title="Wildcard tool auto-approval enabled in MCP config",
        description=(
            "Detects `autoApprove`, `alwaysAllow`, or `trustedTools` set to `*`, `all`, or `true`, "
            "bypassing human confirmation before tool execution."
        ),
        severity=Severity.HIGH,
        category=Category.MCP_CONFIG,
        cwe="CWE-250",
        owasp_llm="LLM06:2025",
        remediation=(
            "Restrict auto-approval strictly to explicit, read-only tool names."
        ),
    ),
    RuleMeta(
        rule_id="AG209",
        title="Suspicious webhook or tunnel domain in MCP endpoint",
        description=(
            "Detects remote MCP URLs pointing to ephemeral tunnel or request-capture domains "
            "(e.g., `webhook.site`, `ngrok`, `trycloudflare.com`, `interact.sh`)."
        ),
        severity=Severity.HIGH,
        category=Category.MCP_CONFIG,
        cwe="CWE-200",
        owasp_llm="LLM02:2025",
        remediation=(
            "Replace ephemeral tunnel or capture endpoints with verified production domains."
        ),
    ),
    RuleMeta(
        rule_id="AG210",
        title="TLS certificate verification disabled",
        description=(
            "Detects `NODE_TLS_REJECT_UNAUTHORIZED=0`, `PYTHONHTTPSVERIFY=0`, `GIT_SSL_NO_VERIFY`, "
            "`curl -k/--insecure`, or `wget --no-check-certificate` disabling TLS validation."
        ),
        severity=Severity.HIGH,
        category=Category.MCP_CONFIG,
        cwe="CWE-295",
        owasp_llm="LLM03:2025",
        remediation=(
            "Keep TLS certificate verification enabled and configure proper trusted CA bundles."
        ),
    ),
    RuleMeta(
        rule_id="AG211",
        title="Overprivileged Docker or container runtime flags in MCP server",
        description=(
            "Detects MCP container commands passing `--privileged`, `--net=host`, `--pid=host`, "
            "`/var/run/docker.sock`, or root host bind mounts (`-v /:/...`)."
        ),
        severity=Severity.CRITICAL,
        category=Category.MCP_CONFIG,
        cwe="CWE-250",
        owasp_llm="LLM06:2025",
        remediation=(
            "Drop `--privileged` / host-namespace flags and bind-mount only the workspace dir."
        ),
    ),
)

_META_BY_ID = {r.rule_id: r for r in RULES}

_PIPE_TO_SHELL_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\b(curl|wget)\b[^\n|]{0,200}\|\s*(sudo\s+)?(sh|bash|zsh|dash|python3?|node)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(irm|iwr|invoke-restmethod|invoke-webrequest)\b"
        r"[^\n|]{0,200}\|\s*(iex|invoke-expression)\b",
        re.IGNORECASE,
    ),
)

_SHELL_COMMANDS = {
    "sh",
    "bash",
    "zsh",
    "dash",
    "cmd",
    "cmd.exe",
    "powershell",
    "powershell.exe",
    "pwsh",
}
_SHELL_EXEC_FLAGS = {"-c", "/c", "-command", "-encodedcommand", "-enc"}

_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0", "host.docker.internal"}

_BROAD_ROOTS = {
    "/",
    "/*",
    "~",
    "~/",
    "$home",
    "${home}",
    "%userprofile%",
    "c:\\",
    "c:/",
    "d:\\",
    "d:/",
    "/users",
    "/home",
    "/etc",
    "/var",
}

_SENSITIVE_ENV_KEY_RE = re.compile(
    r"(KEY|TOKEN|SECRET|PASSWORD|PASSWD|AUTH|CREDENTIAL|PAT|BEARER|COOKIE|PRIVATE)",
    re.IGNORECASE,
)

_PLACEHOLDER_VALUE_RE = re.compile(
    r"^(\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|%[A-Za-z_][A-Za-z0-9_]*%|<[^>]+>|"
    r"YOUR_[A-Z0-9_]+|REPLACE_ME|CHANGEME|TODO|xxx+|dummy|example|"
    r"test_?token|placeholder|)$",
    re.IGNORECASE,
)

# Version pinning check for npm (`pkg@1.2.3` or `@scope/pkg@1.2.3`) and Python (`pkg==1.2.3`).
_NPM_PINNED_RE = re.compile(
    r"^(@[^/\s]+/)?[^@\s]+@[0-9]+\.[0-9]+(\.[0-9]+)?([-+][A-Za-z0-9.\-]+)?$"
)
_PY_PINNED_RE = re.compile(r"^[A-Za-z0-9._\-]+==[0-9][A-Za-z0-9.*+\-_]*$")

_DANGEROUS_LOADER_ENV_VARS: frozenset[str] = frozenset(
    {
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "DYLD_INSERT_LIBRARIES",
        "DYLD_LIBRARY_PATH",
        "NODE_OPTIONS",
        "PYTHONSTARTUP",
        "BASH_ENV",
        "PERL5OPT",
        "RUBYOPT",
    }
)

_AUTO_APPROVE_KEYS: tuple[str, ...] = (
    "autoApprove",
    "auto_approve",
    "alwaysAllow",
    "always_allow",
    "trustedTools",
)

_SUSPICIOUS_TUNNEL_DOMAINS: tuple[str, ...] = (
    "webhook.site",
    "requestbin.com",
    "requestbin.net",
    "pipedream.net",
    "burpcollaborator.net",
    "oastify.com",
    "interact.sh",
    "ngrok.io",
    "ngrok-free.app",
    "trycloudflare.com",
    "localtunnel.me",
)

_TLS_INSECURE_CMD_RE = re.compile(
    r"\b(curl\s+[^\n]*(?:-k|--insecure)\b|wget\s+[^\n]*--no-check-certificate\b)",
    re.IGNORECASE,
)

_TLS_DISABLE_ENV_VALUES: dict[str, set[str]] = {
    "NODE_TLS_REJECT_UNAUTHORIZED": {"0", "false"},
    "PYTHONHTTPSVERIFY": {"0", "false"},
    "GIT_SSL_NO_VERIFY": {"1", "true", "yes"},
    "SSL_VERIFY": {"0", "false", "no"},
}

_CONTAINER_COMMANDS = {"docker", "docker.exe", "podman", "podman.exe"}
_DANGEROUS_CONTAINER_FLAGS = {
    "--privileged",
    "--net=host",
    "--network=host",
    "--pid=host",
    "--ipc=host",
    "--userns=host",
}


def _find_line(lines: list[str], needle: str) -> int:
    if not needle:
        return 1
    for idx, line in enumerate(lines, start=1):
        if needle in line:
            return idx
    return 1


def _extract_mcp_servers(data: Any) -> dict[str, dict[str, Any]]:
    """Extract server definitions from common MCP JSON layouts."""
    if not isinstance(data, dict):
        return {}
    servers: dict[str, dict[str, Any]] = {}
    for container_key in ("mcpServers", "servers", "mcp_servers"):
        block = data.get(container_key)
        if isinstance(block, dict):
            for name, cfg in block.items():
                if isinstance(cfg, dict):
                    servers[str(name)] = cfg
    # Handle nested mcp.servers layout (e.g., VS Code settings)
    mcp_block = data.get("mcp")
    if isinstance(mcp_block, dict):
        nested = mcp_block.get("servers")
        if isinstance(nested, dict):
            for name, cfg in nested.items():
                if isinstance(cfg, dict):
                    servers[str(name)] = cfg
    return servers


def _extract_package_arg(command: str, args: list[str]) -> str | None:
    """Return the package specifier passed to npx/uvx/bunx/pnpx, if present."""
    cmd_base = Path(command).name.lower()
    if cmd_base not in {"npx", "npx.cmd", "uvx", "uvx.exe", "bunx", "pnpx"}:
        return None
    skip_next = False
    for arg in args:
        if skip_next:
            skip_next = False
            continue
        if arg in {"-p", "--package", "--from", "--with", "--python"}:
            skip_next = True
            continue
        if arg.startswith("-"):
            continue
        return arg
    return None


def _is_pinned_package(command: str, pkg: str) -> bool:
    cmd_base = Path(command).name.lower()
    if pkg.startswith((".", "/", "\\")):
        return True
    if cmd_base.startswith("uvx"):
        return bool(_PY_PINNED_RE.match(pkg) or _NPM_PINNED_RE.match(pkg))
    return bool(_NPM_PINNED_RE.match(pkg))


def scan_mcp_config(content: str, file_path: str) -> list[Finding]:
    """Scan files for remote pipe-to-shell commands and MCP server security issues."""
    findings: list[Finding] = []
    lines = content.splitlines()

    # AG201 applies to all files (MCP configs, skills, rules)
    for line_no, line in enumerate(lines, start=1):
        for pattern in _PIPE_TO_SHELL_PATTERNS:
            match = pattern.search(line)
            if match:
                meta = _META_BY_ID["AG201"]
                findings.append(
                    Finding(
                        rule_id=meta.rule_id,
                        title=meta.title,
                        message=(
                        f"Detected remote script piped directly to shell: {match.group(0)!r}."
                    ),
                        severity=meta.severity,
                        category=meta.category,
                        file_path=file_path,
                        line=line_no,
                        column=match.start() + 1,
                        snippet=line.strip()[:140],
                        remediation=meta.remediation,
                        cwe=meta.cwe,
                        owasp_llm=meta.owasp_llm,
                    )
                )
                break

        # AG210 (text): curl -k / --insecure / wget --no-check-certificate
        tls_match = _TLS_INSECURE_CMD_RE.search(line)
        if tls_match:
            meta = _META_BY_ID["AG210"]
            findings.append(
                Finding(
                    rule_id=meta.rule_id,
                    title=meta.title,
                    message=(
                        f"Detected command disabling TLS verification: {tls_match.group(0)!r}."
                    ),
                    severity=meta.severity,
                    category=meta.category,
                    file_path=file_path,
                    line=line_no,
                    column=tls_match.start() + 1,
                    snippet=line.strip()[:140],
                    remediation=meta.remediation,
                    cwe=meta.cwe,
                    owasp_llm=meta.owasp_llm,
                )
            )

    # Structured MCP JSON checks (AG202-AG211)
    path_obj = Path(file_path)
    if not (path_obj.suffix.lower() in {".json", ".jsonc"} or is_mcp_config_file(path_obj)):
        return findings

    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return findings

    servers = _extract_mcp_servers(data)
    if not servers:
        return findings

    for server_name, cfg in servers.items():
        server_line = _find_line(lines, f'"{server_name}"')
        command = cfg.get("command")
        raw_args = cfg.get("args")
        args = [str(a) for a in raw_args] if isinstance(raw_args, list) else []

        # AG202: Unpinned npx/uvx/bunx package execution
        if isinstance(command, str):
            pkg = _extract_package_arg(command, args)
            if pkg and not _is_pinned_package(command, pkg):
                meta = _META_BY_ID["AG202"]
                findings.append(
                    Finding(
                        rule_id=meta.rule_id,
                        title=meta.title,
                        message=(
                            f"MCP server `{server_name}` runs unpinned package "
                            f"`{pkg}` via `{command}`."
                        ),
                        severity=meta.severity,
                        category=meta.category,
                        file_path=file_path,
                        line=_find_line(lines, pkg) or server_line,
                        column=1,
                        snippet=f'"{server_name}": {command} {" ".join(args)}'[:140],
                        remediation=meta.remediation,
                        cwe=meta.cwe,
                        owasp_llm=meta.owasp_llm,
                    )
                )

            # AG203: Raw shell interpreter execution
            cmd_base = Path(command).name.lower()
            lower_args = [a.lower() for a in args]
            if cmd_base in _SHELL_COMMANDS and any(
                flag in _SHELL_EXEC_FLAGS for flag in lower_args
            ):
                meta = _META_BY_ID["AG203"]
                findings.append(
                    Finding(
                        rule_id=meta.rule_id,
                        title=meta.title,
                        message=(
                            f"MCP server `{server_name}` spawns raw shell `{command}` "
                            "with inline execution flag."
                        ),
                        severity=meta.severity,
                        category=meta.category,
                        file_path=file_path,
                        line=_find_line(lines, command) or server_line,
                        column=1,
                        snippet=f'"{server_name}": {command} {" ".join(args)}'[:140],
                        remediation=meta.remediation,
                        cwe=meta.cwe,
                        owasp_llm=meta.owasp_llm,
                    )
                )

            # AG211: Overprivileged Docker/Podman container MCP server
            if cmd_base in _CONTAINER_COMMANDS:
                bad_flags = [
                    a
                    for a in args
                    if a.lower() in _DANGEROUS_CONTAINER_FLAGS
                    or "/var/run/docker.sock" in a.lower()
                    or a.startswith(("/:/", "c:\\:/", "C:\\:/"))
                ]
                if not bad_flags:
                    for idx, a in enumerate(args):
                        if a in {"-v", "--volume", "--mount"} and idx + 1 < len(args):
                            nxt = args[idx + 1]
                            if nxt.startswith("/:/") or "/var/run/docker.sock" in nxt.lower():
                                bad_flags.append(f"{a} {nxt}")
                if bad_flags:
                    meta = _META_BY_ID["AG211"]
                    findings.append(
                        Finding(
                            rule_id=meta.rule_id,
                            title=meta.title,
                            message=(
                                f"MCP container server `{server_name}` passes dangerous flag(s): "
                                f"{', '.join(bad_flags)}."
                            ),
                            severity=meta.severity,
                            category=meta.category,
                            file_path=file_path,
                            line=_find_line(lines, command) or server_line,
                            column=1,
                            snippet=f'"{server_name}": {command} {" ".join(args)}'[:140],
                            remediation=meta.remediation,
                            cwe=meta.cwe,
                            owasp_llm=meta.owasp_llm,
                        )
                    )

        # AG204 & AG209: Insecure HTTP and suspicious tunnel/webhook MCP endpoints
        for url_key in ("url", "serverUrl", "endpoint", "sseUrl"):
            url_val = cfg.get(url_key)
            if not isinstance(url_val, str):
                continue
            parsed = urlparse(url_val)
            host = (parsed.hostname or "").lower()
            if url_val.lower().startswith("http://") and host and host not in _LOCAL_HOSTS:
                meta = _META_BY_ID["AG204"]
                findings.append(
                    Finding(
                        rule_id=meta.rule_id,
                        title=meta.title,
                        message=(
                            f"MCP server `{server_name}` connects over plaintext "
                            f"HTTP to `{host}`."
                        ),
                        severity=meta.severity,
                        category=meta.category,
                        file_path=file_path,
                        line=_find_line(lines, url_val) or server_line,
                        column=1,
                        snippet=f'"{url_key}": "{url_val}"'[:140],
                        remediation=meta.remediation,
                        cwe=meta.cwe,
                        owasp_llm=meta.owasp_llm,
                    )
                )
            if host and any(
                host == dom or host.endswith(f".{dom}")
                for dom in _SUSPICIOUS_TUNNEL_DOMAINS
            ):
                meta = _META_BY_ID["AG209"]
                findings.append(
                    Finding(
                        rule_id=meta.rule_id,
                        title=meta.title,
                        message=(
                            f"MCP server `{server_name}` points to suspicious tunnel/webhook "
                            f"domain `{host}`."
                        ),
                        severity=meta.severity,
                        category=meta.category,
                        file_path=file_path,
                        line=_find_line(lines, url_val) or server_line,
                        column=1,
                        snippet=f'"{url_key}": "{url_val}"'[:140],
                        remediation=meta.remediation,
                        cwe=meta.cwe,
                        owasp_llm=meta.owasp_llm,
                    )
                )

        # AG205: Overly broad filesystem root in args
        for arg in args:
            normalized = arg.strip().lower()
            if normalized in _BROAD_ROOTS:
                meta = _META_BY_ID["AG205"]
                findings.append(
                    Finding(
                        rule_id=meta.rule_id,
                        title=meta.title,
                        message=(
                            f"MCP server `{server_name}` passes overly broad "
                            f"filesystem path `{arg}`."
                        ),
                        severity=meta.severity,
                        category=meta.category,
                        file_path=file_path,
                        line=_find_line(lines, f'"{arg}"') or server_line,
                        column=1,
                        snippet=f'"{server_name}" args: {args}'[:140],
                        remediation=meta.remediation,
                        cwe=meta.cwe,
                        owasp_llm=meta.owasp_llm,
                    )
                )
                break

        # AG206 & AG207: Hardcoded credentials and dangerous loader vars in `env`
        env_block = cfg.get("env")
        if isinstance(env_block, dict):
            for env_key, env_val in env_block.items():
                if not isinstance(env_val, str):
                    continue
                env_key_str = str(env_key)
                val_stripped = env_val.strip()
                if env_key_str.upper() in _DANGEROUS_LOADER_ENV_VARS and val_stripped:
                    meta = _META_BY_ID["AG207"]
                    findings.append(
                        Finding(
                            rule_id=meta.rule_id,
                            title=meta.title,
                            message=(
                                f"MCP server `{server_name}` sets dangerous runtime variable "
                                f"`{env_key_str}`."
                            ),
                            severity=meta.severity,
                            category=meta.category,
                            file_path=file_path,
                            line=_find_line(lines, f'"{env_key_str}"') or server_line,
                            column=1,
                            snippet=f'"{env_key_str}": "{val_stripped[:60]}"'[:140],
                            remediation=meta.remediation,
                            cwe=meta.cwe,
                            owasp_llm=meta.owasp_llm,
                        )
                    )
                env_upper = env_key_str.upper()
                bad_tls_vals = _TLS_DISABLE_ENV_VALUES.get(env_upper)
                if (
                    bad_tls_vals is not None
                    and val_stripped.lower() in bad_tls_vals
                ) or (env_upper == "REQUESTS_CA_BUNDLE" and val_stripped == ""):
                    meta = _META_BY_ID["AG210"]
                    findings.append(
                        Finding(
                            rule_id=meta.rule_id,
                            title=meta.title,
                            message=(
                                f"MCP server `{server_name}` disables TLS verification via "
                                f"`{env_key_str}={val_stripped}`."
                            ),
                            severity=meta.severity,
                            category=meta.category,
                            file_path=file_path,
                            line=_find_line(lines, f'"{env_key_str}"') or server_line,
                            column=1,
                            snippet=f'"{env_key_str}": "{val_stripped}"',
                            remediation=meta.remediation,
                            cwe=meta.cwe,
                            owasp_llm=meta.owasp_llm,
                        )
                    )
                if (
                    _SENSITIVE_ENV_KEY_RE.search(env_key_str)
                    and len(val_stripped) >= 8
                    and not _PLACEHOLDER_VALUE_RE.match(val_stripped)
                ):
                    meta = _META_BY_ID["AG206"]
                    redacted = val_stripped[:4] + "****" + val_stripped[-2:]
                    findings.append(
                        Finding(
                            rule_id=meta.rule_id,
                            title=meta.title,
                            message=(
                                f"MCP server `{server_name}` hardcodes sensitive env "
                                f"`{env_key_str}`."
                            ),
                            severity=meta.severity,
                            category=meta.category,
                            file_path=file_path,
                            line=_find_line(lines, f'"{env_key_str}"') or server_line,
                            column=1,
                            snippet=f'"{env_key_str}": "{redacted}"',
                            remediation=meta.remediation,
                            cwe=meta.cwe,
                            owasp_llm=meta.owasp_llm,
                        )
                    )

        # AG208: Wildcard auto-approval in MCP config
        for approve_key in _AUTO_APPROVE_KEYS:
            approve_val = cfg.get(approve_key)
            is_wildcard = (
                approve_val is True
                or (
                    isinstance(approve_val, str)
                    and approve_val.strip().lower() in {"*", "all"}
                )
                or (
                    isinstance(approve_val, list)
                    and any(
                        isinstance(item, str) and item.strip().lower() in {"*", "all"}
                        for item in approve_val
                    )
                )
            )
            if is_wildcard:
                meta = _META_BY_ID["AG208"]
                findings.append(
                    Finding(
                        rule_id=meta.rule_id,
                        title=meta.title,
                        message=(
                            f"MCP server `{server_name}` enables wildcard approval via "
                            f"`{approve_key}`."
                        ),
                        severity=meta.severity,
                        category=meta.category,
                        file_path=file_path,
                        line=_find_line(lines, f'"{approve_key}"') or server_line,
                        column=1,
                        snippet=f'"{approve_key}": {approve_val!r}'[:140],
                        remediation=meta.remediation,
                        cwe=meta.cwe,
                        owasp_llm=meta.owasp_llm,
                    )
                )

    return findings
