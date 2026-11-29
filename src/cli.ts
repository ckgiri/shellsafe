import { check } from "./check.js";
import type { Result } from "./types.js";

const HELP = `shellsafe: check a shell command before it runs

Usage:
  shellsafe "<command>"        Check a command; exit code 0 = allow, 1 = ask, 2 = block
  shellsafe --json "<command>" Print the full result as JSON
  shellsafe --strict "<command>"  Ask about anything that isn't an everyday command
  shellsafe hook               Claude Code PreToolUse hook (reads the tool call from stdin)
`;

async function readStdin(): Promise<string> {
  let data = "";
  for await (const chunk of process.stdin) data += chunk;
  return data;
}

// Claude Code PreToolUse hook: "ask" and "block" become a confirmation or a denial; "allow" leaves the decision to Claude Code.
async function hook(strict: boolean): Promise<void> {
  let input: { tool_name?: string; tool_input?: { command?: unknown } };
  try {
    input = JSON.parse(await readStdin());
  } catch {
    return;
  }
  if (input.tool_name !== "Bash" || typeof input.tool_input?.command !== "string") return;
  const result = check(input.tool_input.command, { mode: strict ? "strict" : "default" });
  if (result.verdict === "allow") return;
  process.stdout.write(JSON.stringify({
    hookSpecificOutput: {
      hookEventName: "PreToolUse",
      permissionDecision: result.verdict === "block" ? "deny" : "ask",
      permissionDecisionReason: "shellsafe: " + result.reasons.join("; "),
    },
  }));
}

function print(result: Result): void {
  const label = { allow: "ALLOW", ask: "ASK", block: "BLOCK" }[result.verdict];
  console.log(label);
  for (const f of result.findings) console.log(`  - ${f.reason}  [${f.command}]`);
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const json = args.includes("--json");
  const strict = args.includes("--strict");
  const rest = args.filter((a) => a !== "--json" && a !== "--strict");

  if (rest[0] === "hook") return hook(strict);
  if (!rest.length || rest[0] === "--help" || rest[0] === "-h") {
    process.stdout.write(HELP);
    return;
  }
  const command = rest[0] === "-" ? await readStdin() : rest.join(" ");
  const result = check(command, { mode: strict ? "strict" : "default" });
  if (json) console.log(JSON.stringify(result, null, 2));
  else print(result);
  process.exitCode = { allow: 0, ask: 1, block: 2 }[result.verdict];
}

main();
