import { parse, subIndexes, display, NUL, type Command, type Redirect, type Sub } from "./parse.js";
import { pathRisk, isSecretPath, isSystemConfig } from "./paths.js";
import type { Finding, Options, Result, Rule, Verdict } from "./types.js";

const MAX_LENGTH = 20_000;
const MAX_DEPTH = 6;
const PLACEHOLDER = new RegExp(NUL + "\\d+" + NUL, "g");

const SHELLS = new Set(["sh", "bash", "zsh", "dash", "ksh", "fish", "ash"]);
const POWERSHELL = new Set(["pwsh", "powershell"]);
const INTERPRETERS = new Set([
  ...SHELLS, ...POWERSHELL, "cmd", "iex", "invoke-expression",
  "python", "python2", "python3", "node", "deno", "bun", "perl", "ruby", "php", "lua",
]);
const CODE_RUNNERS = new Set(["python", "python2", "python3", "node", "deno", "bun", "perl", "ruby", "php"]);
const DOWNLOADERS = new Set([
  "curl", "wget", "fetch", "aria2c", "http", "https", "xh",
  "iwr", "irm", "invoke-webrequest", "invoke-restmethod",
]);
const RAW_NET = new Set(["nc", "ncat", "netcat", "socat", "telnet"]);
const COPIERS = new Set(["scp", "sftp", "rsync", "ftp"]);
const NET_SENDERS = new Set([...DOWNLOADERS, ...RAW_NET, ...COPIERS, "ssh"]);
const DB_CLIENTS = new Set([
  "psql", "mysql", "mariadb", "sqlite3", "sqlcmd", "mongo", "mongosh",
  "redis-cli", "cqlsh", "clickhouse-client", "duckdb",
]);
// Commands that name a secrets file without reading it out.
const NO_READ = new Set([
  "rm", "unlink", "shred", "ls", "stat", "test", "[", "chmod", "chown", "touch", "mkdir",
  "file", "echo", "printf", "cd", "dirname", "basename", "realpath", "git",
]);
const PREFIXES = new Set([
  "{", "}", "!", "then", "do", "else", "elif", "if", "while", "until", "fi", "done", "esac",
  "time", "nohup", "command", "builtin", "exec", "noglob",
]);

const SQL_DANGER = [
  /\bdrop\s+(table|database|schema|collection|index|user|role)\b/i,
  /\btruncate\s+(table\s+)?[\w"`.]+/i,
  /\bdelete\s+from\s+[\w"`.]+\s*(;|"|'|$)/i,
  /\balter\s+table\s+[\w"`.]+\s+drop\b/i,
  /\bflushall\b|\bflushdb\b/i,
  /\.drop(Database)?\s*\(/,
];
const DB_RESET = /\bprisma\s+migrate\s+reset\b|--force-reset\b|\bdb:(drop|reset)\b|\bmigrate:(fresh|reset)\b|\bmanage\.py\s+flush\b|\bdropdb\b/;
const RISKY_INLINE_CODE = /rmtree|os\.(remove|unlink|system|popen|rmdir)|unlinkSync|rmSync|rmdirSync|fs\.rm\b|rimraf|child_process|subprocess|execSync|spawn|File\.delete|FileUtils\.rm|\bsystem\s*\(|\bexec\s*\(|\bshell_exec\b|`/;

const RANK: Record<Verdict, number> = { allow: 0, ask: 1, block: 2 };

type Add = (rule: Rule, verdict: "ask" | "block", reason: string) => void;

interface Ctx {
  opts: Options;
  out: Finding[];
  vars: Map<string, string>;
  depth: number;
  subs: Sub[];
}

/** Checks a shell command before it runs. Never throws. */
export function check(command: string, options: Options = {}): Result {
  const found: Finding[] = [];
  const src = String(command ?? "");
  try {
    if (src.length > MAX_LENGTH) {
      found.push({ rule: "parse", verdict: "ask", reason: "Too long to check reliably", command: src.slice(0, 80) });
    } else {
      analyze(src, options, found, 0, new Map());
    }
  } catch {
    found.push({ rule: "parse", verdict: "ask", reason: "Couldn't check this command", command: src.slice(0, 200) });
  }

  const seen = new Set<string>();
  const findings = found
    .filter((f) => {
      const key = f.rule + "|" + f.reason + "|" + f.command;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    })
    .sort((a, b) => RANK[b.verdict] - RANK[a.verdict]);

  const verdict: Verdict = findings[0]?.verdict ?? "allow";
  return { verdict, safe: verdict === "allow", reasons: [...new Set(findings.map((f) => f.reason))], findings };
}

/** True when the command can run without asking. */
export function isSafe(command: string, options?: Options): boolean {
  return check(command, options).safe;
}

/** A checker with your policy built in. */
export function createGuard(options: Options = {}) {
  return {
    check: (command: string) => check(command, options),
    isSafe: (command: string) => check(command, options).safe,
  };
}

function analyze(src: string, opts: Options, out: Finding[], depth: number, vars: Map<string, string>): void {
  if (depth > MAX_DEPTH) {
    out.push({ rule: "parse", verdict: "ask", reason: "Nested too deeply to check", command: src.trim().slice(0, 200) });
    return;
  }
  rawChecks(src, out);
  const parsed = parse(src);
  if (parsed.error) {
    out.push({ rule: "parse", verdict: "ask", reason: `Couldn't fully read the command (${parsed.error.toLowerCase()})`, command: src.trim().slice(0, 200) });
  }
  const ctx: Ctx = { opts, out, vars, depth, subs: parsed.subs };
  for (const sub of parsed.subs) analyze(sub.src, opts, out, depth + 1, vars);
  for (const pipeline of parsed.pipelines) checkPipeline(pipeline, ctx);
}

// Patterns that are easier to spot in the raw text than after parsing.
function rawChecks(src: string, out: Finding[]): void {
  const command = src.trim().slice(0, 200);
  if (/:\s*\(\s*\)\s*\{[^}]{0,200}:\s*\|\s*:/.test(src) || /\b(\w{1,40})\s*\(\s*\)\s*\{[^}]{0,200}\b\1\s*\|\s*\1\b/.test(src)) {
    out.push({ rule: "system", verdict: "block", reason: "A fork bomb: starts processes until the machine freezes", command });
  }
  if (/\/dev\/(tcp|udp)\//.test(src)) {
    out.push({ rule: "network", verdict: "block", reason: "Opens a network connection from the shell, a common reverse-shell trick", command });
  }
  if (/\b(iex|invoke-expression)\b/i.test(src) && /\b(iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|downloadfile|net\.webclient)\b/i.test(src)) {
    out.push({ rule: "remote-script", verdict: "block", reason: "Downloads a script and runs it", command });
  }
}

function checkPipeline(pipeline: Command[], ctx: Ctx): void {
  const effective: string[][] = [];
  for (const cmd of pipeline) {
    // What xargs receives: the words of a preceding echo/printf, otherwise unknown until it runs.
    const prev = effective[effective.length - 1];
    const piped = prev && ["echo", "printf"].includes(cmdName(prev[0] ?? "")) ? prev.slice(1).filter((x) => !x.startsWith("-")) : ["$INPUT"];
    const argv = unwrap(cmd.argv, ctx, piped);
    effective.push(argv);
    const text = show(argv.length ? argv : cmd.argv, ctx);
    const local: Finding[] = [];
    const add: Add = (rule, verdict, reason) => local.push({ rule, verdict, reason, command: text });
    if (argv.length) checkCommand(argv, add, ctx);
    checkRedirects(cmd.redirects, argv.length ? cmdName(argv[0]!) : "", add);
    if (argv.length) applyPolicy(argv, text, local, ctx);
    ctx.out.push(...local);
  }
  checkFlow(effective, ctx);
}

// Strips wrappers (sudo, env, nohup, xargs, VAR=x ...) to find the command that really runs.
// Code passed to sh -c, eval and the like is checked on its own.
function unwrap(input: string[], ctx: Ctx, piped: string[] = ["$INPUT"]): string[] {
  let a = input.slice();
  for (let guard = 0; guard < 32 && a.length; guard++) {
    const first = a[0]!;
    if (PREFIXES.has(first)) {
      a = a.slice(1);
      continue;
    }
    if (/^[A-Za-z_]\w*=/.test(first)) {
      const eq = first.indexOf("=");
      ctx.vars.set(first.slice(0, eq), first.slice(eq + 1));
      a = a.slice(1);
      continue;
    }
    const variable = /^\$\{?(\w+)\}?$/.exec(first);
    if (variable) {
      const value = ctx.vars.get(variable[1]!);
      if (value === undefined) break;
      a = [...value.split(/\s+/).filter(Boolean), ...a.slice(1)];
      continue;
    }

    const name = cmdName(first);
    const rest = a.slice(1);
    if (name === "sudo" || name === "doas" || name === "pkexec") {
      ctx.out.push({ rule: "admin", verdict: "ask", reason: "Runs with administrator (root) rights", command: show(a, ctx) });
      a = skipFlags(rest, ["-u", "-g", "-C", "-h", "-p", "-U", "-r", "-t", "-D"]);
      continue;
    }
    if (name === "su") {
      ctx.out.push({ rule: "admin", verdict: "ask", reason: "Runs with administrator (root) rights", command: show(a, ctx) });
      const k = rest.indexOf("-c");
      if (k >= 0 && rest[k + 1] !== undefined) runCode(rest[k + 1]!, ctx, show(a, ctx));
      return [];
    }
    if (name === "env") {
      const r = skipFlags(rest, ["-u", "-C", "-S", "--unset", "--chdir"]);
      if (!r.length) return a;
      a = r;
      continue;
    }
    if (name === "nice") {
      a = skipFlags(rest, ["-n"]);
      continue;
    }
    if (name === "timeout") {
      a = skipFlags(rest, ["-s", "-k", "--signal", "--kill-after"]).slice(1);
      continue;
    }
    if (name === "stdbuf" || name === "ionice" || name === "caffeinate" || name === "unbuffer") {
      a = skipFlags(rest, ["-c", "-n", "-p"]);
      continue;
    }
    if (name === "watch") {
      a = skipFlags(rest, ["-n", "--interval"]);
      if (a.length === 1) {
        runCode(a[0]!, ctx, show(input, ctx));
        return [];
      }
      continue;
    }
    if (name === "xargs") {
      a = skipFlags(rest, ["-I", "-n", "-P", "-d", "-L", "-s", "-E", "-a", "--max-args", "--max-procs", "--delimiter", "--arg-file"]);
      if (!a.length) return ["echo"];
      a = [...a, ...piped];
      continue;
    }
    if (SHELLS.has(name) || POWERSHELL.has(name) || name === "cmd") {
      const k = rest.findIndex((x) => isCodeFlag(name, x));
      if (k < 0) break;
      const flag = rest[k]!;
      if (POWERSHELL.has(name) && /^-(e|ec|enc|encodedcommand)$/i.test(flag)) {
        ctx.out.push({ rule: "inline-code", verdict: "block", reason: "Runs a hidden (base64-encoded) PowerShell command", command: show(a, ctx) });
        return [];
      }
      const code = SHELLS.has(name) ? rest[k + 1] ?? "" : rest.slice(k + 1).join(" ");
      runCode(code, ctx, show(a, ctx));
      return [];
    }
    if ((name === "eval" || name === "iex" || name === "invoke-expression") && rest.length) {
      runCode(rest.join(" "), ctx, show(a, ctx));
      return [];
    }
    break;
  }
  return a;
}

function isCodeFlag(shell: string, flag: string): boolean {
  if (SHELLS.has(shell)) return /^-[a-z]*c[a-z]*$/.test(flag);
  if (shell === "cmd") return /^\/[ck]$/i.test(flag);
  return /^-(c|command|e|ec|enc|encodedcommand)$/i.test(flag);
}

// Checks code handed to another shell: sh -c "...", eval "...".
function runCode(code: string, ctx: Ctx, text: string): void {
  if (fromDownload(code, ctx)) {
    ctx.out.push({ rule: "remote-script", verdict: "block", reason: "Downloads a script and runs it", command: text });
  }
  // Substitutions inside were already checked; here they're just values known only at run time.
  analyze(code.replace(PLACEHOLDER, "$SUB"), ctx.opts, ctx.out, ctx.depth + 1, ctx.vars);
}

function checkCommand(argv: string[], add: Add, ctx: Ctx): void {
  const name = cmdName(argv[0]!);
  const args = argv.slice(1);
  const words = args.map((x) => x.toLowerCase());
  const operands = args.filter((x) => !x.startsWith("-"));

  checkDelete(name, args, add, ctx);
  if (name === "git") checkGit(args, add);
  if (name === "find") checkFind(args, add, ctx);
  checkSecrets(name, args, add, ctx);
  if (NET_SENDERS.has(name)) checkNetwork(name, args, add, ctx);

  // Running downloaded code: bash <(curl ...), node -e "$(curl ...)".
  if (INTERPRETERS.has(name) && args.some((x) => fromDownload(x, ctx))) {
    add("remote-script", "block", "Downloads a script and runs it");
  }
  if (CODE_RUNNERS.has(name)) {
    const k = args.findIndex((x) => /^(-c|-e|--eval|-p|--print|-r)$/.test(x));
    if (k >= 0 && RISKY_INLINE_CODE.test(args[k + 1] ?? "")) {
      add("inline-code", "ask", "Runs inline code that deletes files or starts other programs");
    }
  }

  // Disks
  if (/^mkfs(\.|$)/.test(name) || ["fdisk", "sfdisk", "cfdisk", "parted", "gdisk", "sgdisk", "wipefs", "mkswap", "diskpart", "format-volume", "clear-disk", "initialize-disk"].includes(name) ||
    (name === "diskutil" && words.some((x) => /^(erase|partitiondisk|zerodisk|secureerase|reformat)/.test(x)))) {
    add("disk", "block", "Formats or repartitions a disk");
  }
  if (name === "dd" && args.some((x) => /^of=\/dev\/(?!null$|zero$|stdout$|stderr$)/.test(x))) {
    add("disk", "block", "Writes directly to a disk device, which can wipe it");
  }

  // The machine itself
  if (["shutdown", "reboot", "halt", "poweroff", "stop-computer", "restart-computer"].includes(name) ||
    ((name === "init" || name === "telinit") && /^[06]$/.test(args[0] ?? "")) ||
    (name === "systemctl" && /^(poweroff|reboot|halt|kexec)$/.test(words[0] ?? ""))) {
    add("system", "block", "Shuts down or restarts the machine");
  }
  if (name === "kill" && args[args.length - 1] === "-1") add("system", "block", "Kills every process you own");
  if (name === "killall" || name === "pkill") add("system", "ask", "Stops processes by name");
  if (name === "systemctl" && /^(stop|disable|mask)$/.test(words[0] ?? "")) add("system", "ask", "Stops or disables a system service");
  if (name === "crontab") {
    if (args.includes("-r")) add("system", "ask", "Deletes all scheduled cron jobs");
    else if (operands.length || args.includes("-")) add("system", "ask", "Replaces scheduled cron jobs");
  }
  if ((name === "iptables" && hasShort(args, "F")) || (name === "ufw" && words[0] === "disable")) {
    add("system", "ask", "Turns off or clears the firewall");
  }

  // Permissions
  if (name === "chmod" || name === "chown" || name === "chgrp") {
    const recursive = hasShort(args, "R") || hasLong(args, "--recursive");
    for (const t of operands.slice(1)) {
      if (recursive && pathRisk(t) === "critical") add("permissions", "block", `Changes permissions of ${describe(t)} recursively`);
    }
    const mode = operands[0] ?? "";
    if (name === "chmod" && (/^0*[0-7]?[0-7][0-7][2367]$/.test(mode) || /(^|,)[ugo]*[ao][ugo]*[+=][rwxXst]*w/.test(mode))) {
      add("permissions", "ask", "Makes files writable by every user");
    }
    if (name === "chmod" && (/^0*[2-7][0-7]{3}$/.test(mode) || /[+=][rwxX]*s/.test(mode))) {
      add("permissions", "ask", "Sets setuid/setgid, so the program runs with its owner's rights");
    }
  }

  // Writing system and start-up files
  if (name === "tee" || name === "cp" || name === "mv" || name === "install" || name === "ln" || (name === "sed" && args.some((x) => /^-[a-z]*i/.test(x) || x.startsWith("--in-place")))) {
    const targets = name === "tee" || name === "sed" ? operands : operands.slice(-1);
    for (const t of targets) {
      if (isSystemConfig(t)) add("system", "ask", `Changes a system or shell start-up file (${t})`);
      else if (name === "tee" && isSecretPath(t)) add("secrets", "ask", `Writes to a secrets file (${t})`);
    }
  }

  checkInfrastructure(name, args, words, add);

  // Databases
  const line = argv.join(" ");
  if (DB_CLIENTS.has(name) && SQL_DANGER.some((re) => re.test(line))) add("database", "ask", "Runs a destructive database query");
  if (DB_RESET.test(line)) add("database", "ask", "Resets or drops a database");

  // Publishing
  const sub = operands[0]?.toLowerCase();
  if (["npm", "pnpm", "yarn", "bun"].includes(name)) {
    if (sub === "publish") add("publish", "ask", "Publishes a package to the registry");
    if (sub === "unpublish" || sub === "deprecate") add("publish", "ask", "Unpublishes or deprecates a package");
  }
  if ((name === "cargo" && sub === "publish") || (name === "twine" && sub === "upload") || (name === "gem" && sub === "push") ||
    ((name === "vsce" || name === "ovsx") && sub === "publish") || ((name === "poetry" || name === "uv" || name === "flit") && sub === "publish") ||
    (name === "dotnet" && words.includes("nuget") && words.includes("push")) || (name === "mvn" && words.includes("deploy"))) {
    add("publish", "ask", "Publishes a package to the registry");
  }
}

function checkDelete(name: string, args: string[], add: Add, ctx: Ctx): void {
  const windows = ["remove-item", "ri", "del", "erase", "rd", "rmdir"].includes(name);
  if (!windows && !["rm", "unlink", "shred", "rimraf", "trash"].includes(name)) return;

  let recursive: boolean;
  if (name === "rimraf") recursive = true;
  else if (name === "rd" || name === "rmdir") recursive = args.some((x) => /^\/s$/i.test(x));
  else if (windows) recursive = args.some((x) => /^(-r|-recurse|\/s)$/i.test(x));
  else recursive = hasShort(args, "r") || hasShort(args, "R") || hasLong(args, "--recursive");
  if ((name === "rd" || name === "rmdir") && !recursive) return;

  if (args.includes("--no-preserve-root")) add("delete-files", "block", "Deletes the whole file system (--no-preserve-root)");

  for (const t of targetsOf(args, windows)) {
    const risk = pathRisk(t);
    const shown = display(t, ctx.subs);
    if (name === "shred") {
      add("delete-files", risk === "critical" ? "block" : "ask", `Permanently destroys ${shown}`);
    } else if (recursive) {
      if (risk === "critical") add("delete-files", "block", `Deletes ${describe(t)} and everything in it`);
      else if (risk === "outside") add("delete-files", "ask", `Deletes ${shown} and everything in it, outside the project folder`);
      else if (risk === "dynamic") add("delete-files", "ask", `Deletes a path only known when it runs (${shown})`);
    } else if (risk === "critical") {
      add("delete-files", "ask", `Deletes every file in ${describe(t)}`);
    } else if (isSystemConfig(t)) {
      add("delete-files", "ask", `Deletes a system file (${shown})`);
    } else if (isSecretPath(t)) {
      add("delete-files", "ask", `Deletes a key or secrets file (${shown})`);
    }
  }
}

function targetsOf(args: string[], windows: boolean): string[] {
  const out: string[] = [];
  let afterDashes = false;
  for (const x of args) {
    if (afterDashes) out.push(x);
    else if (x === "--") afterDashes = true;
    else if (x.startsWith("-") || (windows && /^\/[a-z]$/i.test(x))) continue;
    else out.push(x);
  }
  return out;
}

function checkGit(args: string[], add: Add): void {
  const g = skipFlags(args, ["-C", "-c", "--git-dir", "--work-tree", "--namespace"]);
  const sub = g[0];
  const r = g.slice(1);
  const force = hasShort(r, "f") || hasLong(r, "--force");
  switch (sub) {
    case "push":
      if (force || hasLong(r, "--force-with-lease", "--force-if-includes") || r.some((x) => /^\+./.test(x))) {
        add("git-history", "ask", "Force-pushes, which can overwrite commits on the remote");
      }
      if (hasShort(r, "d") || hasLong(r, "--delete") || r.some((x) => /^:./.test(x))) add("git-history", "ask", "Deletes a branch or tag on the remote");
      if (hasLong(r, "--mirror")) add("git-history", "ask", "Mirrors the repository, deleting remote branches that don't exist locally");
      break;
    case "reset":
      if (hasLong(r, "--hard")) add("git-history", "ask", "Throws away uncommitted changes (reset --hard)");
      break;
    case "clean":
      if (force) {
        add("git-history", "ask", hasShort(r, "x") || hasShort(r, "X")
          ? "Deletes untracked and ignored files, including local config like .env"
          : "Deletes untracked files");
      }
      break;
    case "branch":
      if (r.includes("-D") || ((hasShort(r, "d") || hasLong(r, "--delete")) && force)) {
        add("git-history", "ask", "Force-deletes a branch, even if it isn't merged");
      }
      break;
    case "checkout": {
      const dashes = r.indexOf("--");
      if ((dashes >= 0 && dashes < r.length - 1) || r.includes(".") || force) add("git-history", "ask", "Discards local changes to files");
      break;
    }
    case "restore":
      if (!(r.includes("--staged") || r.includes("-S")) || r.includes("--worktree") || r.includes("-W")) {
        add("git-history", "ask", "Discards local changes to files");
      }
      break;
    case "stash":
      if (r[0] === "drop" || r[0] === "clear") add("git-history", "ask", "Deletes saved stashes");
      break;
    case "filter-branch":
    case "filter-repo":
      add("git-history", "ask", "Rewrites the whole history");
      break;
    case "update-ref":
      if (hasShort(r, "d")) add("git-history", "ask", "Deletes a git reference");
      break;
    case "reflog":
      if (r[0] === "expire" || r[0] === "delete") add("git-history", "ask", "Removes recovery points from the reflog");
      break;
    case "gc":
      if (r.some((x) => x.startsWith("--prune=now"))) add("git-history", "ask", "Removes recovery points from the reflog");
      break;
    case "add":
      if (r.some(isSecretPath)) add("secrets", "ask", "Adds a secrets file to git, where it may be committed and pushed");
      break;
    case "commit":
      if (hasLong(r, "--no-verify") || r.includes("-n")) add("git-history", "ask", "Skips the commit hooks (--no-verify)");
      break;
  }
}

function checkFind(args: string[], add: Add, ctx: Ctx): void {
  const firstExpr = args.findIndex((x) => x.startsWith("-") || x === "(" || x === "!");
  const paths = args.slice(0, firstExpr < 0 ? args.length : firstExpr);
  if (!paths.length) paths.push(".");
  const filtered = args.some((x) => /^-(i?name|i?path|i?regex|type|mtime|mmin|newer|size|empty|user|wholename)$/.test(x));

  if (args.includes("-delete")) {
    for (const p of paths) {
      const risk = pathRisk(p);
      const here = /^\.\/*$/.test(p);
      if (risk === "critical" && !filtered) add("delete-files", "block", `Deletes everything in ${describe(p)}`);
      else if ((risk === "critical" && !here) || risk === "outside" || risk === "dynamic") {
        add("delete-files", "ask", `Deletes matching files in ${describe(p)}, outside the project folder`);
      }
    }
  }

  // find ... -exec rm -rf {} \;  is checked as the command it runs.
  for (let k = 0; k < args.length; k++) {
    if (!/^-(exec|execdir|ok|okdir)$/.test(args[k]!)) continue;
    const end = args.findIndex((x, j) => j > k && (x === ";" || x === "+"));
    // With no filter, {} is every file under the path, so treat it as the path itself.
    const found = paths.map((p) => (!filtered ? p : /^\.\/*$/.test(p) ? "./found" : p.replace(/\/+$/, "") + "/found"));
    const inner = args.slice(k + 1, end < 0 ? args.length : end).flatMap((x) => (x === "{}" ? found : [x]));
    const argv = unwrap(inner, ctx);
    if (argv.length) checkCommand(argv, add, ctx);
    if (end > k) k = end;
  }
}

function checkSecrets(name: string, args: string[], add: Add, ctx: Ctx): void {
  if (name === "printenv" || (name === "env" && !args.length) || (name === "set" && !args.length) ||
    (name === "export" && (!args.length || args[0] === "-p")) || (name === "declare" && (args.includes("-x") || args.includes("-p"))) ||
    (["get-childitem", "gci", "dir", "ls"].includes(name) && args.some((x) => /^env:/i.test(x)))) {
    add("secrets", "ask", "Prints environment variables, which often hold secrets");
  }
  if ((name === "echo" || name === "printf") && args.some((x) => /\$\{?\w*(secret|token|passw(or)?d|api_?key|private_?key)\w*\}?/i.test(x))) {
    add("secrets", "ask", "Prints a secret from an environment variable");
  }
  if (NO_READ.has(name) || NET_SENDERS.has(name)) return;
  for (const x of args) {
    if (isSecretPath(x)) add("secrets", "ask", `Reads a secrets file (${display(x, ctx.subs)})`);
  }
}

function checkNetwork(name: string, args: string[], add: Add, ctx: Ctx): void {
  if (RAW_NET.has(name)) {
    if (args.some((x) => /^(-e|-c|--exec|--sh-exec|--lua-exec)$/.test(x)) || args.some((x) => /^(exec|system):/i.test(x))) {
      add("network", "block", "Opens a remote shell on this machine (reverse shell)");
    } else {
      add("network", "ask", "Opens a raw network connection");
    }
  }
  if (COPIERS.has(name) && args.some(isSecretPath)) add("exfiltration", "block", "Copies a secrets file to another machine");

  for (const file of uploadedFiles(args)) {
    if (isSecretPath(file)) add("exfiltration", "block", `Sends a secrets file (${file}) over the network`);
    else if (file !== "-") add("exfiltration", "ask", `Uploads a local file (${display(file, ctx.subs)})`);
  }
  if (args.some((x) => subReadsSecrets(x, ctx))) add("exfiltration", "block", "Sends secrets over the network");
}

const UPLOAD_FLAGS = ["-d", "--data", "--data-binary", "--data-urlencode", "--json", "-F", "--form", "-T", "--upload-file", "--post-file", "--body-file"];

function uploadedFiles(args: string[]): string[] {
  const files: string[] = [];
  for (let k = 0; k < args.length; k++) {
    const x = args[k]!;
    const eq = x.indexOf("=");
    let flag: string | undefined;
    let value: string | undefined;
    if (UPLOAD_FLAGS.includes(x)) {
      flag = x;
      value = args[++k];
    } else if (x.startsWith("--") && eq > 0 && UPLOAD_FLAGS.includes(x.slice(0, eq))) {
      flag = x.slice(0, eq);
      value = x.slice(eq + 1);
    } else if (/^-[dFT]./.test(x)) {
      flag = x.slice(0, 2);
      value = x.slice(2);
    }
    if (!flag || value === undefined) continue;
    if (["-T", "--upload-file", "--post-file", "--body-file"].includes(flag)) files.push(value);
    else if (flag === "-F" || flag === "--form") {
      const m = /=[@<]([^;]+)/.exec(value);
      if (m) files.push(m[1]!);
    } else if (value.startsWith("@")) files.push(value.slice(1));
  }
  return files;
}

function checkInfrastructure(name: string, args: string[], words: string[], add: Add): void {
  const sub = (flagsWithValue: string[]) => skipFlags(args, flagsWithValue).map((x) => x.toLowerCase());

  if (["terraform", "tofu", "terragrunt"].includes(name)) {
    if (words.includes("destroy")) add("infrastructure", "ask", "Destroys infrastructure (terraform destroy)");
    else if (words.includes("apply") && words.some((x) => x === "-auto-approve" || x === "--auto-approve")) {
      add("infrastructure", "ask", "Applies infrastructure changes without review (-auto-approve)");
    }
    if (words[0] === "state" && words[1] === "rm") add("infrastructure", "ask", "Removes resources from Terraform state");
  }
  if (name === "pulumi" && (words.includes("destroy") || (words.includes("up") && words.some((x) => x === "--yes" || x === "-y")))) {
    add("infrastructure", "ask", "Destroys or changes infrastructure without review");
  }
  if (["cdk", "sls", "serverless"].includes(name) && (words.includes("destroy") || words.includes("remove"))) {
    add("infrastructure", "ask", "Destroys a deployed stack");
  }
  if (name === "kubectl" || name === "oc") {
    const s = sub(["-n", "--namespace", "--context", "--kubeconfig", "--cluster", "--user", "-s", "--server"]);
    if (s[0] === "delete") add("infrastructure", "ask", "Deletes Kubernetes resources");
    if (s[0] === "drain") add("infrastructure", "ask", "Drains a Kubernetes node");
    if (s[0] === "scale" && words.some((x) => x === "--replicas=0")) add("infrastructure", "ask", "Scales a workload down to zero");
  }
  if (name === "helm" && ["uninstall", "delete", "del", "un"].includes(sub(["-n", "--namespace", "--kube-context"])[0] ?? "")) {
    add("infrastructure", "ask", "Uninstalls a Helm release");
  }
  if (name === "docker" || name === "podman") {
    const s = words.filter((x) => !x.startsWith("-"));
    if (["system", "volume", "container", "image", "network", "builder"].includes(s[0] ?? "") && (s[1] === "prune" || s[1] === "rm")) {
      add("infrastructure", "ask", "Deletes Docker data");
    }
    if ((s[0] === "rm" || s[0] === "rmi") && hasShort(args, "f")) add("infrastructure", "ask", "Force-removes Docker containers or images");
    if (s[0] === "push") add("publish", "ask", "Pushes an image to a registry");
  }
  if (name === "aws") {
    if (words.includes("s3") && (words.includes("rb") || (words.includes("rm") && words.includes("--recursive")))) {
      add("infrastructure", "ask", "Deletes S3 buckets or objects");
    } else if (words.includes("s3") && words.includes("sync") && words.includes("--delete")) {
      add("infrastructure", "ask", "Syncs with --delete, removing files that don't exist locally");
    } else if (words.some((x) => /^(delete|terminate|remove|deregister|purge|destroy)-/.test(x))) {
      add("infrastructure", "ask", "Deletes cloud resources");
    }
  }
  if (["gcloud", "az", "doctl", "flyctl", "fly", "heroku", "vercel", "netlify", "railway", "firebase", "supabase", "wrangler"].includes(name) &&
    words.some((x) => /^(delete|destroy|remove|rm|apps:destroy|projects:delete)$/.test(x))) {
    add("infrastructure", "ask", "Deletes cloud resources");
  }
  if (name === "gh") {
    const [a, b] = words;
    if (a === "repo" && b === "delete") add("infrastructure", "block", "Deletes a GitHub repository");
    if (a === "repo" && b === "edit" && words.some((x) => x.startsWith("--visibility"))) add("infrastructure", "ask", "Changes a repository's visibility");
    if (a === "release" && b === "create") add("publish", "ask", "Creates a public release");
    if (a === "release" && b === "delete") add("publish", "ask", "Deletes a release");
    if (a === "secret" && (b === "set" || b === "delete")) add("secrets", "ask", "Changes repository secrets");
  }
}

function checkRedirects(redirects: Redirect[], name: string, add: Add): void {
  for (const r of redirects) {
    const t = r.target;
    if (r.op.includes(">")) {
      if (/^\/dev\/(sd|hd|nvme|disk|rdisk|mmcblk|xvd|vd)/.test(t)) add("disk", "block", "Writes directly to a disk device, which can wipe it");
      else if (isSystemConfig(t)) add("system", "ask", `Changes a system or shell start-up file (${t})`);
      else if (isSecretPath(t)) add("secrets", "ask", `Writes to a secrets file (${t})`);
    } else if (r.op === "<" && isSecretPath(t)) {
      if (NET_SENDERS.has(name)) add("exfiltration", "block", `Sends a secrets file (${t}) over the network`);
      else add("secrets", "ask", `Reads a secrets file (${t})`);
    }
  }
}

// Risks that come from how commands in a pipeline connect: curl ... | sh, cat .env | curl ...
function checkFlow(effective: string[][], ctx: Ctx): void {
  if (effective.length < 2) return;
  const names = effective.map((a) => cmdName(a[0] ?? ""));
  const command = effective.map((a) => show(a, ctx)).join(" | ");
  const add = (rule: Rule, verdict: "ask" | "block", reason: string) => ctx.out.push({ rule, verdict, reason, command });

  for (let k = 1; k < names.length; k++) {
    if (!INTERPRETERS.has(names[k]!)) continue;
    if (names.slice(0, k).some((n) => DOWNLOADERS.has(n))) add("remote-script", "block", "Downloads a script and runs it");
    else if (effective.slice(0, k).some(isDecoder)) add("remote-script", "block", "Decodes hidden text and runs it as code");
  }
  const sender = names.findIndex((n, k) => k > 0 && NET_SENDERS.has(n));
  if (sender > 0 && effective.slice(0, sender).some(readsSecrets)) add("exfiltration", "block", "Sends secrets over the network");
  if (names.some((n) => DB_CLIENTS.has(n)) && SQL_DANGER.some((re) => re.test(command))) add("database", "ask", "Runs a destructive database query");
}

function isDecoder(argv: string[]): boolean {
  const name = cmdName(argv[0] ?? "");
  const args = argv.slice(1);
  if (name === "base64" || name === "base32" || name === "basenc") return args.some((x) => x === "-d" || x === "-D" || x === "--decode");
  if (name === "xxd") return hasShort(args, "r");
  if (name === "openssl") return args.includes("-d") || args.includes("-base64") && args.includes("-d");
  if (name === "certutil") return args.some((x) => /^-decode/i.test(x));
  return false;
}

function readsSecrets(argv: string[]): boolean {
  const name = cmdName(argv[0] ?? "");
  if (name === "printenv" || (name === "env" && argv.length === 1)) return true;
  return argv.slice(1).some(isSecretPath);
}

function fromDownload(word: string, ctx: Ctx): boolean {
  return subIndexes(word).some((k) => {
    const sub = ctx.subs[k];
    return !!sub && parse(sub.src).pipelines.flat().some((c) => DOWNLOADERS.has(cmdName(c.argv[0] ?? "")));
  });
}

function subReadsSecrets(word: string, ctx: Ctx): boolean {
  return subIndexes(word).some((k) => {
    const sub = ctx.subs[k];
    return !!sub && parse(sub.src).pipelines.flat().some((c) => readsSecrets(c.argv) || c.redirects.some((r) => r.op === "<" && isSecretPath(r.target)));
  });
}

// Policy: block patterns always win; allow patterns turn "ask" into "allow"; strict mode asks about the unfamiliar.
function applyPolicy(argv: string[], text: string, local: Finding[], ctx: Ctx): void {
  const { allow = [], block = [], mode = "default" } = ctx.opts;
  const plain = argv.join(" ");
  const blocked = block.find((p) => matches(p, plain));
  if (blocked) local.push({ rule: "policy", verdict: "block", reason: `Blocked by your policy ("${blocked}")`, command: text });
  if (allow.some((p) => matches(p, plain))) {
    for (let k = local.length - 1; k >= 0; k--) if (local[k]!.verdict === "ask") local.splice(k, 1);
    return;
  }
  if (mode === "strict" && !local.length && !isEveryday(argv)) {
    local.push({ rule: "unknown", verdict: "ask", reason: "Not on the list of everyday commands (strict mode)", command: text });
  }
}

function matches(pattern: string, command: string): boolean {
  const body = pattern.trim().replace(/\s+/g, " ").replace(/[.+?^${}()|[\]\\*]/g, "\\$&").replace(/\\\*/g, ".*").replace(/ \.\*$/, "( .*)?");
  return new RegExp("^" + body + "$", "i").test(command.trim().replace(/\s+/g, " "));
}

const EVERYDAY = new Set([
  "ls", "pwd", "cd", "echo", "printf", "cat", "head", "tail", "less", "more", "wc", "sort", "uniq", "cut", "tr",
  "grep", "rg", "ag", "find", "fd", "which", "where", "whoami", "date", "true", "false", "test", "[", "diff",
  "file", "stat", "du", "df", "tree", "basename", "dirname", "realpath", "jq", "awk", "sed", "mkdir", "touch",
  "cp", "mv", "tsc", "eslint", "prettier", "vitest", "jest", "pytest",
]);
const GIT_EVERYDAY = new Set([
  "status", "diff", "log", "show", "add", "commit", "fetch", "pull", "switch", "branch", "checkout", "stash",
  "remote", "rev-parse", "blame", "tag", "restore", "merge", "init", "clone", "ls-files", "push",
]);
const PKG_EVERYDAY = new Set([
  "test", "t", "run", "install", "i", "ci", "ls", "list", "outdated", "audit", "build", "lint", "add", "why", "view", "info",
]);

function isEveryday(argv: string[]): boolean {
  const name = cmdName(argv[0]!);
  const sub = argv.slice(1).find((x) => !x.startsWith("-"));
  if (name === "git") return GIT_EVERYDAY.has(skipFlags(argv.slice(1), ["-C", "-c"])[0] ?? "");
  if (["npm", "pnpm", "yarn", "bun"].includes(name)) return sub === undefined || PKG_EVERYDAY.has(sub);
  return EVERYDAY.has(name);
}

function cmdName(word: string): string {
  const base = word.split(/[\\/]/).pop() ?? word;
  return base.toLowerCase().replace(/\.(exe|cmd|bat|com)$/, "");
}

function hasShort(args: string[], ch: string): boolean {
  return args.some((a) => /^-[A-Za-z]+$/.test(a) && a.includes(ch));
}

function hasLong(args: string[], ...names: string[]): boolean {
  return args.some((a) => names.some((n) => a === n || a.startsWith(n + "=")));
}

function skipFlags(args: string[], withValue: string[]): string[] {
  let k = 0;
  while (k < args.length) {
    const x = args[k]!;
    if (x === "--") {
      k++;
      break;
    }
    if (!x.startsWith("-") || x === "-") break;
    k += withValue.includes(x) ? 2 : 1;
  }
  return args.slice(k);
}

function describe(raw: string): string {
  const p = raw.replace(/\\/g, "/");
  if (/^\/+\*?$/.test(p)) return "the whole file system";
  if (/^(~|\$home|\$\{home\})(\/+\*?)?$/i.test(p)) return "your home folder";
  if (/^(\.|\.\/+|\.\/+\*|\*|\.\*|\.\/+\.\*)$/.test(p)) return "the current folder";
  if (/^(\.\.\/*)+\*?$/.test(p)) return "a parent folder";
  if (/^[a-z]:(\/+\*?)?$/i.test(p)) return `the ${p.slice(0, 2).toUpperCase()} drive`;
  if (/^\/[^/]+\/?\*?$/.test(p)) return `${p} (a system folder)`;
  return p;
}

function show(argv: string[], ctx: Ctx): string {
  return argv
    .map((w) => display(w, ctx.subs))
    .map((w) => (w === "" ? '""' : /[\s;&|<>]/.test(w) ? JSON.stringify(w) : w))
    .join(" ");
}
