import * as fs from "node:fs";
import { open, lstat, type FileHandle } from "node:fs/promises";
import * as path from "node:path";
import { UnsafePathError } from "./errors.js";

const DRIVE = /^[A-Za-z]:/;
const IS_WINDOWS = process.platform === "win32";

function checkPart(part: string): void {
  if (typeof part !== "string") throw new TypeError("path parts must be strings");
  if (part.includes("\0")) throw new UnsafePathError("path contains a NUL byte");
  if (part.includes("\\")) throw new UnsafePathError("backslashes are not allowed in path parts");
  if (part.startsWith("/")) throw new UnsafePathError("absolute paths are not allowed");
  if (DRIVE.test(part)) throw new UnsafePathError("drive-letter paths are not allowed");
  if (IS_WINDOWS && part.includes(":")) throw new UnsafePathError("colons are not allowed in path parts on Windows");
  if (part.split("/").includes("..")) throw new UnsafePathError("'..' is not allowed in path parts");
}

/** realpath that also works when the tail of the path does not exist yet. */
function realpathLoose(p: string, depth = 0): string {
  if (depth > 40) throw new UnsafePathError("too many levels of symbolic links");
  let cur = path.resolve(p);
  const tail: string[] = [];
  for (;;) {
    try {
      const real = fs.realpathSync.native(cur);
      return path.join(real, ...[...tail].reverse());
    } catch (e) {
      const code = (e as NodeJS.ErrnoException).code;
      if (code === "ELOOP") throw new UnsafePathError("too many levels of symbolic links");
      if (code !== "ENOENT" && code !== "ENOTDIR") throw e;
      try {
        const st = fs.lstatSync(cur);
        if (st.isSymbolicLink()) {
          const target = path.resolve(path.dirname(cur), fs.readlinkSync(cur));
          return realpathLoose(path.join(target, ...[...tail].reverse()), depth + 1);
        }
      } catch (inner) {
        if (inner instanceof UnsafePathError) throw inner;
      }
      const parent = path.dirname(cur);
      if (parent === cur) return path.join(cur, ...[...tail].reverse());
      tail.push(path.basename(cur));
      cur = parent;
    }
  }
}

function baseReal(base: string): string {
  let real: string;
  try {
    real = fs.realpathSync.native(base);
  } catch {
    throw new UnsafePathError(`base is not a directory: ${base}`);
  }
  if (!fs.statSync(real).isDirectory()) throw new UnsafePathError(`base is not a directory: ${base}`);
  return real;
}

function inside(root: string, p: string): boolean {
  const rel = path.relative(root, p);
  return rel === "" || (rel !== ".." && !rel.startsWith(".." + path.sep) && !path.isAbsolute(rel));
}

/**
 * Join untrusted relative parts onto base and return the resolved path.
 *
 * Rejects absolute paths, '..', NUL bytes, backslashes and drive or UNC
 * prefixes, resolves symlinks, and checks that the result is base or below it
 * by path components, not string prefixes. The answer is only true when it is
 * computed; use safeOpen to open files without following symlinks.
 */
export function safeJoin(base: string, ...parts: string[]): string {
  for (const p of parts) checkPart(p);
  const root = baseReal(base);
  const real = realpathLoose(path.join(root, ...parts));
  if (!inside(root, real)) throw new UnsafePathError("path resolves outside the base directory");
  return real;
}

export type OpenFlags = "r" | "r+" | "w" | "w+" | "a" | "a+" | "wx" | "wx+" | "ax" | "ax+";

export interface SafeOpenOptions {
  flags?: OpenFlags;
  /** File mode for newly created files. Default 0o600. */
  mode?: number;
}

const C = fs.constants;
const FLAG_BITS: Record<OpenFlags, number> = {
  r: C.O_RDONLY,
  "r+": C.O_RDWR,
  w: C.O_WRONLY | C.O_CREAT | C.O_TRUNC,
  "w+": C.O_RDWR | C.O_CREAT | C.O_TRUNC,
  a: C.O_WRONLY | C.O_CREAT | C.O_APPEND,
  "a+": C.O_RDWR | C.O_CREAT | C.O_APPEND,
  wx: C.O_WRONLY | C.O_CREAT | C.O_EXCL,
  "wx+": C.O_RDWR | C.O_CREAT | C.O_EXCL,
  ax: C.O_WRONLY | C.O_CREAT | C.O_APPEND | C.O_EXCL,
  "ax+": C.O_RDWR | C.O_CREAT | C.O_APPEND | C.O_EXCL,
};

/**
 * Open a regular file below base. Symlinks anywhere below base are refused.
 *
 * Node has no openat, so this opens the final component with O_NOFOLLOW and
 * then checks that the opened file is the same inode that a fresh lookup
 * finds inside base. A directory swapped for a symlink between the check and
 * the open is detected after the fact and the handle is closed.
 */
export async function safeOpen(base: string, parts: string | string[], options: SafeOpenOptions = {}): Promise<FileHandle> {
  const list = typeof parts === "string" ? [parts] : parts;
  const flagName = options.flags ?? "r";
  const bits = FLAG_BITS[flagName];
  if (bits === undefined) throw new TypeError(`unsupported flags: ${String(flagName)}`);
  for (const p of list) checkPart(p);
  const root = baseReal(base);
  const lexical = path.join(root, ...list);
  if (!inside(root, lexical) || lexical === root) throw new UnsafePathError("path refers to the base directory or outside it");
  const real = safeJoin(root, ...list);
  if (real !== lexical) throw new UnsafePathError("a symlink is in the way");
  let fh: FileHandle;
  try {
    fh = await open(lexical, bits | (C.O_NOFOLLOW ?? 0), options.mode ?? 0o600);
  } catch (e) {
    const code = (e as NodeJS.ErrnoException).code;
    if (code === "ELOOP" || code === "ENOTDIR" || code === "EMLINK") {
      throw new UnsafePathError("a symlink or non-directory is in the way");
    }
    throw e;
  }
  try {
    const st = await fh.stat();
    if (!st.isFile()) throw new UnsafePathError("not a regular file");
    const again = realpathLoose(lexical);
    const lst = await lstat(lexical);
    if (again !== lexical || lst.ino !== st.ino || lst.dev !== st.dev) {
      throw new UnsafePathError("file changed while it was being opened");
    }
    return fh;
  } catch (e) {
    await fh.close();
    throw e;
  }
}
