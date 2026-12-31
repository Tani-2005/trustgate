import { TrustGateError, type InMemoryTrustGateStore } from "./store.ts";
import type {
  ErasureTaskView,
  OutboxEventRecord,
  ProcessorAck,
} from "./types.ts";

const DAY_MS = 24 * 60 * 60 * 1000;
const HOUR_MS = 60 * 60 * 1000;

export interface OutboxDispatchResult {
  readonly processed: number;
  readonly published: number;
  readonly retried: number;
  readonly dead_lettered: number;
}

export type OutboxHandler = (
  event: OutboxEventRecord,
) => Promise<void> | void;

export async function drainOutbox(
  store: InMemoryTrustGateStore,
  handlers: Record<string, OutboxHandler>,
  options?: {
    tenant_id?: string;
    max_attempts?: number;
    backoff_ms?: number;
  },
): Promise<OutboxDispatchResult> {
  const maxAttempts = options?.max_attempts ?? 3;
  const backoffMs = options?.backoff_ms ?? 1000;
  const nowMs = store.now().getTime();

  const events = store.listOutboxEvents(options?.tenant_id);
  let processed = 0;
  let published = 0;
  let retried = 0;
  let dead_lettered = 0;

  for (const event of events) {
    if (event.status !== "pending" && event.status !== "retry") {
      continue;
    }
    const dueMs = new Date(event.next_attempt_at).getTime();
    if (!Number.isNaN(dueMs) && dueMs > nowMs) {
      continue;
    }

    const handler = handlers[event.topic] ?? handlers["*"];
    if (!handler) {
      continue;
    }

    event.status = "processing";
    event.attempts += 1;
    processed += 1;

    try {
      await handler(event);
      event.status = "published";
      event.published_at = store.nowIso();
      event.last_error = null;
      published += 1;
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      event.last_error = message;
      if (event.attempts >= maxAttempts) {
        event.status = "dead_letter";
        dead_lettered += 1;
        store.appendAuditInternal(
          event.tenant_id,
          "outbox-worker",
          "outbox.dead_letter",
          "outbox_event",
          event.id,
          {
            topic: event.topic,
            attempts: event.attempts,
            error: message,
          },
        );
      } else {
        const delayMs = backoffMs * 2 ** Math.max(0, event.attempts - 1);
        event.status = "retry";
        event.next_attempt_at = new Date(
          store.now().getTime() + delayMs,
        ).toISOString();
        retried += 1;
      }
    }
  }

  return { processed, published, retried, dead_lettered };
}

export function advanceProcessorAck(
  store: InMemoryTrustGateStore,
  params: {
    tenant_id: string;
    erasure_task_id: string;
    processor_name: string;
    stage: ProcessorAck["stage"];
    reason?: string | null;
    actor: string;
  },
): ErasureTaskView {
  const task = store
    .listErasureTasks(params.tenant_id)
    .find((t) => t.id === params.erasure_task_id);
  if (!task) {
    throw new TrustGateError(
      404,
      "erasure_task_not_found",
      `Erasure task "${params.erasure_task_id}" not found.`,
    );
  }

  const normalizedName = params.processor_name.trim();
  if (!normalizedName) {
    throw new TrustGateError(
      400,
      "invalid_processor_name",
      "processor_name is required.",
    );
  }

  if (params.stage === "held_with_reason" && !params.reason?.trim()) {
    throw new TrustGateError(
      400,
      "processor_hold_reason_required",
      "held_with_reason stage requires a non-empty reason.",
    );
  }

  const existingIndex = task.processor_acks.findIndex(
    (ack) => ack.processor_name === normalizedName,
  );
  const existing =
    existingIndex >= 0 ? task.processor_acks[existingIndex] : undefined;

  if (
    existing &&
    (existing.stage === "erased" || existing.stage === "held_with_reason") &&
    params.stage === "ack_received"
  ) {
    throw new TrustGateError(
      409,
      "invalid_processor_ack_transition",
      `Processor "${normalizedName}" cannot regress from "${existing.stage}" to "ack_received".`,
    );
  }

  const nowIso = store.nowIso();
  const nextAck: ProcessorAck = {
    processor_name: normalizedName,
    stage: params.stage,
    reason: params.reason?.trim() || null,
    updated_at: nowIso,
  };

  const nextAcks = [...task.processor_acks];
  if (existingIndex >= 0) {
    nextAcks[existingIndex] = nextAck;
  } else {
    nextAcks.push(nextAck);
  }

  const allErased =
    nextAcks.length > 0 && nextAcks.every((ack) => ack.stage === "erased");
  const anyHeld = nextAcks.some((ack) => ack.stage === "held_with_reason");

  if (allErased && !anyHeld) {
    return store.updateErasureTask(
      params.tenant_id,
      params.erasure_task_id,
      { status: "done", processor_acks: nextAcks },
      params.actor,
    );
  }

  if (anyHeld && task.held_by_rule_id) {
    return store.updateErasureTask(
      params.tenant_id,
      params.erasure_task_id,
      {
        status: "held",
        held_by_rule_id: task.held_by_rule_id,
        hold_reason:
          params.reason?.trim() ||
          task.hold_reason ||
          "Processor reported hold_with_reason",
        processor_acks: nextAcks,
      },
      params.actor,
    );
  }

  // Persist intermediate ack progression (e.g. ack_received or partial erased)
  // without prematurely marking the parent erasure task done/held.
  return store.recordErasureProcessorAcks(
    params.tenant_id,
    params.erasure_task_id,
    nextAcks,
    `erasure.processor_${params.stage}`,
    {
      processor_name: normalizedName,
      stage: params.stage,
      reason: nextAck.reason,
    },
    params.actor,
  );
}

export function computeRightsSla(
  dueAtIso: string,
  now?: Date,
): { days_remaining: number; overdue: boolean } {
  const dueMs = new Date(dueAtIso).getTime();
  if (Number.isNaN(dueMs)) {
    throw new TrustGateError(
      400,
      "invalid_due_at",
      "Invalid due_at timestamp.",
    );
  }
  const nowMs = (now ?? new Date()).getTime();
  const overdue = nowMs > dueMs;
  const rawDays = Math.ceil((dueMs - nowMs) / DAY_MS);
  return {
    days_remaining: rawDays === 0 ? 0 : rawDays,
    overdue,
  };
}

export function computeBreachAlerts(
  awareAtIso: string,
  boardReportDueAtIso: string,
  extensionUntilIso: string | null,
  boardReportSentAtIso: string | null,
  now?: Date,
): {
  effective_due_at: string;
  hours_elapsed: number;
  alerts: ("24h" | "48h" | "60h" | "overdue")[];
} {
  const awareMs = new Date(awareAtIso).getTime();
  if (Number.isNaN(awareMs)) {
    throw new TrustGateError(
      400,
      "invalid_aware_at",
      "Invalid aware_at timestamp.",
    );
  }
  const effectiveSource = extensionUntilIso ?? boardReportDueAtIso;
  const effectiveDueMs = new Date(effectiveSource).getTime();
  if (Number.isNaN(effectiveDueMs)) {
    throw new TrustGateError(
      400,
      "invalid_due_at",
      "Invalid breach report due timestamp.",
    );
  }

  const nowMs = (now ?? new Date()).getTime();
  const rawHoursElapsed = (nowMs - awareMs) / HOUR_MS;
  const hours_elapsed = rawHoursElapsed > 0 ? rawHoursElapsed : 0;

  const alerts: ("24h" | "48h" | "60h" | "overdue")[] = [];
  if (!boardReportSentAtIso) {
    if (rawHoursElapsed >= 24) alerts.push("24h");
    if (rawHoursElapsed >= 48) alerts.push("48h");
    if (rawHoursElapsed >= 60) alerts.push("60h");
    if (nowMs > effectiveDueMs) alerts.push("overdue");
  }

  return {
    effective_due_at: new Date(effectiveDueMs).toISOString(),
    hours_elapsed,
    alerts,
  };
}
