import type { ReportRecord } from './events.js';

export declare const QUEUE_LIMIT: number;
export declare const BATCH_SIZE: number;
export declare const MAX_BATCHES_PER_FLUSH: number;
export declare const BACKOFF_BASE_MS: number;
export declare const BACKOFF_MAX_MS: number;
export declare const STALE_MS: number;
export declare const TOUCH_MS: number;

export interface QueueDirectoryEntry {
  name: string;
  kind: string;
}

export interface QueueIo {
  read(path: string): Promise<string>;
  write(path: string, text: string): Promise<void>;
  list(dir: string): Promise<QueueDirectoryEntry[]>;
  post(url: string, body: string): Promise<{ status: number; ok: boolean }>;
}

export interface QueueState {
  records: ReportRecord[];
  attempts: number;
  nextAttemptAt: number;
  dirty: boolean;
  sending: boolean;
  owner: string | undefined;
  previousOwner: string | undefined;
  path: string | null;
  lastWriteAt: number;
  ownFile: string | null;
  spare: string | null;
  otlpLogsUrl: string | null;
}

export interface DecodedQueueFile {
  updatedAt: number;
  owner: string | undefined;
  otlpLogsUrl: string | null;
  records: ReportRecord[];
}

export interface QueueLocation {
  dir: string;
  ownName: string;
  owner?: string;
  nowMs: number;
}

export interface PersistQueueOptions {
  claim?: boolean;
  fallback?: string;
}

export interface FlushQueueOptions {
  url: string;
  path: string | null;
  nowMs: number;
  modVersion: string;
}

export type FlushQueueResult = 'busy' | 'idle' | 'waiting' | 'sent' | 'failed';

export declare function createQueueState(): QueueState;
export declare function enqueue(state: QueueState, record: ReportRecord): void;
export declare function backoffDelay(attempts: number): number;
export declare function encodeQueueFile(
  records: ReportRecord[],
  nowMs: number,
  owner?: string,
  otlpLogsUrl?: string | null,
): string;
export declare function decodeQueueFile(text: string): DecodedQueueFile | null;
export declare function queueFileName(sessionId?: string | null): string;
export declare function restoreQueue(io: QueueIo, state: QueueState, where: QueueLocation): Promise<number>;
export declare function claimQueuePath(io: QueueIo, state: QueueState, where: QueueLocation): Promise<string>;
export declare function persistQueue(
  io: QueueIo,
  state: QueueState,
  path: string,
  nowMs: number,
  options?: PersistQueueOptions,
): Promise<string>;
export declare function flushQueue(
  io: QueueIo,
  state: QueueState,
  options: FlushQueueOptions,
): Promise<FlushQueueResult>;
