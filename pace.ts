// Copied from loam-sync src/pace.ts (ADR 0021, golden vector test/golden/pace.json there).
//
// Under RLN every message a node publishes comes out of one budget shared by every
// app on the device, so "send my root fingerprint every 15 s, in every room" does
// not scale. The Pacer is the Trickle timer (RFC 6206) for one container:
//   - one round at a random point in the second half of each interval;
//   - skipped when a peer already said the same thing in this interval;
//   - the interval doubles while nothing happens, and shrinks when something does.
// Times are milliseconds from any clock the caller likes; no timers inside.
import type { CatchupMsg } from "./catchup";

export interface PaceConfig {
  minMs?: number; // after a join, a reconnect, or a peer that disagrees
  activeMs?: number; // after an event was added to the log
  emptyMs?: number; // the longest interval while the log is still empty
  maxMs?: number; // the longest interval when idle
}

export class Pacer {
  readonly minMs: number;
  readonly activeMs: number;
  readonly emptyMs: number;
  readonly maxMs: number;
  private start = 0;
  private len = 0; // 0 = not started
  private fireAt = 0;
  private done = false;
  private heard = false;
  private seen: string[] = []; // disagreeing rounds we already reacted to

  constructor(cfg: PaceConfig = {}, private rnd: () => number = Math.random) {
    this.minMs = cfg.minMs ?? 15_000;
    this.activeMs = cfg.activeMs ?? 60_000;
    this.emptyMs = cfg.emptyMs ?? 60_000;
    this.maxMs = cfg.maxMs ?? 600_000;
  }

  private begin(now: number, len: number): void {
    this.start = now;
    this.len = len;
    this.fireAt = now + len / 2 + Math.floor((this.rnd() * len) / 2);
    this.done = false;
    this.heard = false;
  }

  private shrink(now: number, to: number): void {
    if (this.len === 0 || this.len > to) this.begin(now, to);
  }

  /** Joined, reconnected, or the user asked: rounds are frequent again. */
  reset(now: number): void {
    this.seen = [];
    this.begin(now, this.minMs);
  }

  /** My log gained an event (mine or a peer's). */
  changed(now: number): void {
    this.shrink(now, this.activeMs);
  }

  /** A peer's root fingerprint matched my log: it spoke for me in this interval. */
  heardSame(): void {
    this.heard = true;
  }

  /** A peer's root fingerprint differs. A peer that can never agree (it lacks a key, say)
   *  repeats the same fingerprints, so each one only speeds us up once. */
  heardDifferent(msg: CatchupMsg, now: number): void {
    const key = msg.from + "|" + (msg.t === "fp" ? msg.fps.join() : "");
    if (this.seen.includes(key)) return;
    this.seen.push(key);
    if (this.seen.length > 32) this.seen.shift();
    this.shrink(now, this.minMs);
  }

  /** Call on every tick. True = publish buildInitial() now. */
  due(now: number, empty = false): boolean {
    if (this.len === 0 || now < this.start) this.begin(now, this.minMs);
    let fire = false;
    if (!this.done && now >= this.fireAt) {
      this.done = true;
      fire = !this.heard;
    }
    if (now >= this.start + this.len) this.begin(now, Math.min(this.len * 2, empty ? this.emptyMs : this.maxMs));
    return fire;
  }
}

/** Ids handled a moment ago: don't ask for, or serve, the same event twice because several
 *  peers answered one round. */
export class Recent {
  private at = new Map<string, number>();
  constructor(readonly ttlMs = 10_000) {}

  /** The ids not seen within ttlMs; they count as seen from now on. */
  fresh(ids: string[], now: number): string[] {
    for (const [id, t] of this.at) if (now - t >= this.ttlMs || now < t) this.at.delete(id);
    const out: string[] = [];
    for (const id of ids)
      if (!this.at.has(id)) {
        this.at.set(id, now);
        out.push(id);
      }
    return out;
  }
}
