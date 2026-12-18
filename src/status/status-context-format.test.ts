import { expect, it } from "vitest";
import { contextBudgetStatusFixture } from "../config/sessions/context-budget.test-support.js";
import {
  formatContextTokensValue,
  formatEstimatedContextBudgetTokens,
} from "./status-context-format.js";

it.each([
  [undefined, 400, "?/400"],
  [0, 400, "0/400 (0%)"],
  [100, null, "100/?"],
  [100, 0, "100/?"],
  [500, 10, "500/10 (999%)"],
] as const)(
  "formats measured context usage for %s tokens with a window of %s",
  (used, window, expected) => {
    expect(formatContextTokensValue(used, window)).toBe(expected);
  },
);

it.each([
  [400, "~99/400 (25% est)"],
  [undefined, "~99/? (est)"],
  [0, "~99/? (est)"],
] as const)("formats estimates with a window of %s", (window, expected) => {
  const estimate = contextBudgetStatusFixture({
    estimatedPromptTokens: 99.9,
    contextTokenBudget: 800,
  });

  expect(formatEstimatedContextBudgetTokens(estimate, window)).toBe(expected);
});

it.each([undefined, -1, Number.NaN])("omits a missing or invalid estimate (%s)", (value) => {
  const estimate = value === undefined
    ? undefined
    : contextBudgetStatusFixture({ estimatedPromptTokens: value });

  expect(formatEstimatedContextBudgetTokens(estimate, 400)).toBeNull();
});
