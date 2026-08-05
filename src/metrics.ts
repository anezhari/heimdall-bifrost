// SPDX-License-Identifier: Apache-2.0
/**
 * Tiny Prometheus-style metrics registry — no dependency, no background timers.
 * Exposes counters plus one latency histogram, rendered in the text exposition
 * format for scraping at GET /metrics.
 *
 * Label values never carry transcript content: only bounded, low-cardinality
 * values (verdict action, rule id, signature-failure reason, request result).
 */

const DURATION_BUCKETS_MS = [1, 2, 5, 10, 25, 50, 100, 250, 500, 1000] as const;

function escapeLabel(value: string): string {
  return value.replace(/\\/g, "\\\\").replace(/\n/g, "\\n").replace(/"/g, '\\"');
}

function renderLabels(labels: Record<string, string>): string {
  const keys = Object.keys(labels);
  if (keys.length === 0) return "";
  const inner = keys.map((k) => `${k}="${escapeLabel(labels[k] ?? "")}"`).join(",");
  return `{${inner}}`;
}

function keyOf(name: string, labels: Record<string, string>): string {
  return name + renderLabels(labels);
}

interface CounterSeries {
  name: string;
  labels: Record<string, string>;
  value: number;
}

export interface Metrics {
  incRequest(result: "allow" | "deny" | "rejected" | "error" | "too_large"): void;
  incVerdict(action: "allow" | "deny", rule: string | null): void;
  incSignatureFailure(reason: string): void;
  observeDurationMs(ms: number): void;
  render(): string;
}

export function createMetrics(): Metrics {
  const counters = new Map<string, CounterSeries>();

  const histogram = {
    counts: new Array<number>(DURATION_BUCKETS_MS.length).fill(0),
    inf: 0,
    sum: 0,
    count: 0,
  };

  function inc(name: string, labels: Record<string, string>, by = 1): void {
    const key = keyOf(name, labels);
    const existing = counters.get(key);
    if (existing) existing.value += by;
    else counters.set(key, { name, labels, value: by });
  }

  function renderCounter(name: string, help: string): string {
    const lines = [`# HELP ${name} ${help}`, `# TYPE ${name} counter`];
    let any = false;
    for (const series of counters.values()) {
      if (series.name !== name) continue;
      any = true;
      lines.push(`${name}${renderLabels(series.labels)} ${series.value}`);
    }
    if (!any) lines.push(`${name} 0`);
    return lines.join("\n");
  }

  return {
    incRequest: (result) => inc("heimdall_requests_total", { result }),
    incVerdict: (action, rule) => inc("heimdall_verdicts_total", { action, rule: rule ?? "none" }),
    incSignatureFailure: (reason) => inc("heimdall_signature_failures_total", { reason }),
    observeDurationMs: (ms) => {
      histogram.sum += ms;
      histogram.count += 1;
      let placed = false;
      for (let i = 0; i < DURATION_BUCKETS_MS.length; i++) {
        if (ms <= DURATION_BUCKETS_MS[i]!) {
          histogram.counts[i]! += 1;
          placed = true;
          break;
        }
      }
      if (!placed) histogram.inf += 1;
    },
    render: () => {
      const parts: string[] = [
        renderCounter("heimdall_requests_total", "Governed requests handled, by result."),
        renderCounter("heimdall_verdicts_total", "Verdicts returned, by action and matched rule."),
        renderCounter(
          "heimdall_signature_failures_total",
          "Requests rejected due to signature verification, by reason.",
        ),
      ];

      // Histogram: bucket counts are cumulative (Prometheus convention).
      const h: string[] = [
        "# HELP heimdall_request_duration_ms Verdict computation latency in milliseconds.",
        "# TYPE heimdall_request_duration_ms histogram",
      ];
      let cumulative = 0;
      for (let i = 0; i < DURATION_BUCKETS_MS.length; i++) {
        cumulative += histogram.counts[i]!;
        h.push(`heimdall_request_duration_ms_bucket{le="${DURATION_BUCKETS_MS[i]}"} ${cumulative}`);
      }
      cumulative += histogram.inf;
      h.push(`heimdall_request_duration_ms_bucket{le="+Inf"} ${cumulative}`);
      h.push(`heimdall_request_duration_ms_sum ${histogram.sum}`);
      h.push(`heimdall_request_duration_ms_count ${histogram.count}`);
      parts.push(h.join("\n"));

      return parts.join("\n\n") + "\n";
    },
  };
}
