import assert from "node:assert";
import { test } from "node:test";

import { RateLimiter } from "./rateLimit";

test("allows up to the limit then blocks", () => {
  const rl = new RateLimiter(3, 1000);
  assert.ok(rl.allow("a", 0));
  assert.ok(rl.allow("a", 10));
  assert.ok(rl.allow("a", 20));
  assert.ok(!rl.allow("a", 30));
});

test("resets after the window", () => {
  const rl = new RateLimiter(1, 1000);
  assert.ok(rl.allow("a", 0));
  assert.ok(!rl.allow("a", 500));
  assert.ok(rl.allow("a", 1000));
});

test("keys are independent", () => {
  const rl = new RateLimiter(1, 1000);
  assert.ok(rl.allow("a", 0));
  assert.ok(rl.allow("b", 0));
});
