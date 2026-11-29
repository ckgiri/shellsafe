import { NUL } from "./parse.js";

export type PathRisk = "critical" | "outside" | "dynamic" | "local";

const CRITICAL = [
  /^\/+\*?$/, // / and /*
  /^\/+(bin|boot|dev|etc|home|lib|lib32|lib64|opt|proc|root|sbin|srv|sys|usr|var|users|system|applications|library|private)(\/+\*?)?$/i,
  /^(~|\$home|\$\{home\})(\/+\*?)?$/i, // ~, ~/, ~/*, $HOME
  /^~[\w.-]+\/?$/, // ~otheruser
  /^[a-z]:(\/+\*?)?$/i, // C:, C:/
  /^[a-z]:\/+(windows|users|program files[^/]*|programdata)\/*$/i,
  /^(\.|\.\/+|\.\/+\*|\*|\.\*|\.\/+\.\*)$/, // the whole current folder
  /^(\.\.\/*)+\*?$/, // .., ../.., ../*
];

/** How risky it is to delete or change a path, judged from its text alone. */
export function pathRisk(raw: string): PathRisk {
  const p = raw.replace(/\\/g, "/");
  if (CRITICAL.some((re) => re.test(p))) return "critical";
  if (p.includes(NUL) || p.includes("$") || p.includes("`")) return "dynamic";
  if (/^(\/|~|[a-z]:\/)/i.test(p) || /(^|\/)\.\.(\/|$)/.test(p)) return "outside";
  return "local";
}

const SECRET_FILES = [
  /(^|\/)\.env(\.[\w-]+)?$/i,
  /(^|\/)\.ssh(\/|$)/,
  /(^|\/)id_(rsa|dsa|ecdsa|ed25519)$/,
  /(^|\/)\.aws\/(credentials|config)$/,
  /(^|\/)\.(npmrc|pypirc|netrc|git-credentials|pgpass)$/,
  /(^|\/)\.docker\/config\.json$/,
  /(^|\/)\.kube\/config$/,
  /(^|\/)\.gnupg(\/|$)/,
  /\.(pem|key|p12|pfx|jks|keystore)$/i,
  /(^|\/)(credentials|secrets?)\.(json|ya?ml|toml)$/i,
  /^\/etc\/(shadow|gshadow|sudoers)/,
  /^\/proc\/[^/]+\/environ$/,
];
const SECRET_TEMPLATES = /\.env\.(example|sample|template|dist|defaults)$/i;

/** True for paths that usually hold keys, tokens or passwords. */
export function isSecretPath(raw: string): boolean {
  const p = raw.replace(/\\/g, "/");
  if (SECRET_TEMPLATES.test(p)) return false;
  return SECRET_FILES.some((re) => re.test(p));
}

/** True for a variable name that usually holds a secret: $GITHUB_TOKEN, ${API_KEY}. */
export const SECRET_VARIABLE = /\$\{?\w*(secret|token|passw(or)?d|api_?key|private_?key|credential)\w*\}?/i;

const SYSTEM_CONFIG = [
  /^\/etc\//,
  /^\/(usr|bin|sbin|boot|lib)\//,
  /^(~|\$home|\$\{home\})\/\.(bashrc|zshrc|profile|bash_profile|zprofile|zshenv|config\/fish\/config\.fish|gitconfig)$/i,
  /^(~|\$home|\$\{home\})\/\.ssh\/(authorized_keys|config)$/i,
];

/** True for system files and shell start-up files. */
export function isSystemConfig(raw: string): boolean {
  const p = raw.replace(/\\/g, "/");
  return SYSTEM_CONFIG.some((re) => re.test(p));
}
