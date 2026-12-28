import { expect, it } from "vitest";
import { WORKBOARD_ALL_BOARDS_FILTER } from "../../lib/workboard/board-filter.ts";
import { workboardPageTarget } from "./page-target.ts";

it.each([
  { boardId: undefined, path: [] },
  { boardId: "", path: [] },
  { boardId: WORKBOARD_ALL_BOARDS_FILTER, path: [] },
  { boardId: "default", path: ["default"] },
  { boardId: "Ops-Board", path: ["Ops-Board"] },
])("preserves the board path and omits card params for $boardId", ({ boardId, path }) => {
  expect(workboardPageTarget(boardId)).toStrictEqual({ id: "workboard", path });
});

it("keeps the exact selected board and card in a linked target", () => {
  expect(workboardPageTarget("Ops-Board", "Card-Mixed-001")).toStrictEqual({
    id: "workboard",
    path: ["Ops-Board"],
    params: { cardId: "Card-Mixed-001" },
  });
});

it("can link a card from All Boards without adding a board path", () => {
  expect(workboardPageTarget(WORKBOARD_ALL_BOARDS_FILTER, "Card-Mixed-001")).toStrictEqual({
    id: "workboard",
    path: [],
    params: { cardId: "Card-Mixed-001" },
  });
});

it("keeps an explicit empty card param when clearing a linked card", () => {
  expect(workboardPageTarget("Ops-Board", "")).toStrictEqual({
    id: "workboard",
    path: ["Ops-Board"],
    params: { cardId: "" },
  });
});
