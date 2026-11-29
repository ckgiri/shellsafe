export type Verdict = "allow" | "ask" | "block";

export type Rule =
  | "delete-files"
  | "git-history"
  | "remote-script"
  | "secrets"
  | "exfiltration"
  | "network"
  | "disk"
  | "system"
  | "permissions"
  | "admin"
  | "infrastructure"
  | "database"
  | "publish"
  | "inline-code"
  | "policy"
  | "unknown"
  | "parse";

export interface Finding {
  /** Which kind of risk this is. */
  rule: Rule;
  /** "ask" means a person should confirm; "block" means don't run it. */
  verdict: "ask" | "block";
  /** A plain-English explanation. */
  reason: string;
  /** The part of the command line that triggered it. */
  command: string;
}

export interface Result {
  /** The strictest verdict across all findings; "allow" when there are none. */
  verdict: Verdict;
  /** True when the verdict is "allow". */
  safe: boolean;
  /** Unique reasons, most serious first. */
  reasons: string[];
  findings: Finding[];
}

export interface Options {
  /**
   * Commands that are fine to run without asking, as patterns: "npm test", "npm run *", "git diff *".
   * They turn "ask" into "allow" for matching commands, never "block".
   */
  allow?: string[];
  /** Commands that must never run, as patterns: "git push *", "docker *". */
  block?: string[];
  /** "strict" asks before any command that isn't on shellsafe's list of everyday commands. */
  mode?: "default" | "strict";
}
