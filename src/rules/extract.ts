// SPDX-License-Identifier: Apache-2.0
/**
 * Turn a prompt frame into a flat list of scannable text segments, honoring the
 * ruleset's `scan` config. Segments keep their originating role so a rule can
 * restrict itself to, say, only user-authored content.
 *
 * Unknown block types contribute any string-valued fields they carry, so a
 * forward-compatible block still gets scanned rather than silently ignored.
 */

import type { ContentBlock, Message, PromptFrame, Role, ScanConfig } from "../types.ts";

export interface Segment {
  role: Role | string;
  kind: "text" | "tool_use" | "tool_result" | "attachment" | "other";
  text: string;
}

function stringifyInput(input: unknown): string {
  if (input === undefined || input === null) return "";
  if (typeof input === "string") return input;
  try {
    return JSON.stringify(input);
  } catch {
    return String(input);
  }
}

function blockToSegment(
  role: Role | string,
  block: ContentBlock,
  scan: ScanConfig,
): Segment | null {
  switch (block.type) {
    case "text":
      if (!scan.includeText) return null;
      return { role, kind: "text", text: (block as { text?: string }).text ?? "" };

    case "tool_use": {
      if (!scan.includeToolUse) return null;
      const b = block as { tool_name?: string; input?: unknown };
      const text = [b.tool_name ?? "", stringifyInput(b.input)].join(" ").trim();
      return { role, kind: "tool_use", text };
    }

    case "tool_result": {
      if (!scan.includeToolResults) return null;
      const b = block as { tool_name?: string; content?: string };
      const text = [b.tool_name ?? "", b.content ?? ""].join(" ").trim();
      return { role, kind: "tool_result", text };
    }

    case "attachment": {
      if (!scan.includeAttachments) return null;
      const b = block as { file_name?: string; text?: string };
      const text = [b.file_name ?? "", b.text ?? ""].join("\n").trim();
      return { role, kind: "attachment", text };
    }

    default: {
      // Forward-compatible: scan any string fields on an unrecognized block.
      const parts: string[] = [];
      for (const value of Object.values(block as Record<string, unknown>)) {
        if (typeof value === "string") parts.push(value);
      }
      if (parts.length === 0) return null;
      return { role, kind: "other", text: parts.join(" ") };
    }
  }
}

export function extractSegments(frame: PromptFrame, scan: ScanConfig): Segment[] {
  const segments: Segment[] = [];
  const messages: Message[] = Array.isArray(frame.messages) ? frame.messages : [];

  for (const message of messages) {
    const role = message.role;
    // Global role gate from scan config.
    if (!scan.roles.includes(role as Role)) continue;
    const content: ContentBlock[] = Array.isArray(message.content) ? message.content : [];
    for (const block of content) {
      if (!block || typeof block !== "object" || typeof block.type !== "string") continue;
      const segment = blockToSegment(role, block, scan);
      if (segment && segment.text.length > 0) segments.push(segment);
    }
  }

  return segments;
}
