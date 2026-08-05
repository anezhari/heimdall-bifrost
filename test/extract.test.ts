// SPDX-License-Identifier: Apache-2.0
import { test } from "node:test";
import assert from "node:assert/strict";
import { extractSegments } from "../src/rules/extract.ts";
import type { PromptFrame, ScanConfig } from "../src/types.ts";

const FULL_SCAN: ScanConfig = {
  roles: ["user", "assistant"],
  includeText: true,
  includeToolUse: true,
  includeToolResults: true,
  includeAttachments: true,
};

function frame(messages: PromptFrame["messages"]): PromptFrame {
  return {
    type: "prompt",
    request_id: "r",
    tenant_id: null,
    actor: { type: "user", id: null, email_address: null },
    source: { application: "claude-ai" },
    messages,
    session_id: null,
    model: null,
    metadata: {},
  };
}

test("extracts plain user text", () => {
  const segs = extractSegments(
    frame([{ role: "user", content: [{ type: "text", text: "hello" }] }]),
    FULL_SCAN,
  );
  assert.equal(segs.length, 1);
  assert.equal(segs[0]?.kind, "text");
  assert.equal(segs[0]?.text, "hello");
  assert.equal(segs[0]?.role, "user");
});

test("scan.roles filters out non-scanned roles", () => {
  const scan: ScanConfig = { ...FULL_SCAN, roles: ["user"] };
  const segs = extractSegments(
    frame([
      { role: "user", content: [{ type: "text", text: "u" }] },
      { role: "assistant", content: [{ type: "text", text: "a" }] },
    ]),
    scan,
  );
  assert.equal(segs.length, 1);
  assert.equal(segs[0]?.text, "u");
});

test("include toggles suppress the corresponding block kinds", () => {
  const scan: ScanConfig = { ...FULL_SCAN, includeText: false };
  const segs = extractSegments(
    frame([{ role: "user", content: [{ type: "text", text: "nope" }] }]),
    scan,
  );
  assert.equal(segs.length, 0);
});

test("tool_use contributes tool name and JSON-serialized input", () => {
  const segs = extractSegments(
    frame([
      {
        role: "assistant",
        content: [{ type: "tool_use", tool_name: "bash", input: { cmd: "rm -rf /" } }],
      },
    ]),
    FULL_SCAN,
  );
  assert.equal(segs[0]?.kind, "tool_use");
  assert.match(segs[0]?.text ?? "", /bash/);
  assert.match(segs[0]?.text ?? "", /rm -rf/);
});

test("tool_result contributes its content", () => {
  const segs = extractSegments(
    frame([
      {
        role: "user",
        content: [{ type: "tool_result", tool_name: "reader", content: "secret payload" }],
      },
    ]),
    FULL_SCAN,
  );
  assert.equal(segs[0]?.kind, "tool_result");
  assert.match(segs[0]?.text ?? "", /secret payload/);
});

test("attachment contributes file name and extracted text", () => {
  const segs = extractSegments(
    frame([
      {
        role: "user",
        content: [
          {
            type: "attachment",
            file_name: "q2.pdf",
            media_type: "application/pdf",
            size_bytes: 10,
            text: "revenue up",
          },
        ],
      },
    ]),
    FULL_SCAN,
  );
  assert.equal(segs[0]?.kind, "attachment");
  assert.match(segs[0]?.text ?? "", /q2\.pdf/);
  assert.match(segs[0]?.text ?? "", /revenue up/);
});

test("unknown block types still surface their string fields (forward compat)", () => {
  const segs = extractSegments(
    frame([
      { role: "user", content: [{ type: "future_widget", label: "surprise", count: 3 } as never] },
    ]),
    FULL_SCAN,
  );
  assert.equal(segs.length, 1);
  assert.equal(segs[0]?.kind, "other");
  assert.match(segs[0]?.text ?? "", /surprise/);
  assert.doesNotMatch(segs[0]?.text ?? "", /3/); // non-string fields ignored
});

test("malformed blocks and empty text are skipped", () => {
  const segs = extractSegments(
    frame([
      {
        role: "user",
        content: [{ type: "text", text: "" }, { foo: "bar" } as never, null as never],
      },
    ]),
    FULL_SCAN,
  );
  assert.equal(segs.length, 0);
});
