// Panel behavior fixed after the security audit (D-1, D-4, D-13, D-16).

import { describe, expect, it } from "vitest";
import { activityReporter, choiceStands, enterTarget, folderDescendants, selectedIndex } from "./model";

describe("panel safety", () => {
  it("smoke_ui_activity_reports_throttled", () => {
    // D-1: key presses and clicks are reported (at most every few seconds); nothing else.
    let time = 0;
    let reports = 0;
    const report = activityReporter(() => (reports += 1), () => time, 5000);
    report();
    time = 1000;
    report();
    expect(reports).toBe(1);
    time = 6000;
    report();
    expect(reports).toBe(2);
  });

  it("smoke_ui_selection_kept_by_key_across_reloads", () => {
    // D-4: the user arrowed to "c"; a background reload adds a row above it.
    const before = ["a", "b", "c"];
    expect(selectedIndex(before, "c")).toBe(2);
    const after = ["new", "a", "b", "c"];
    expect(after[selectedIndex(after, "c")]).toBe("c");
    // Removed entry or nothing chosen yet: the first row.
    expect(selectedIndex(["a", "b"], "c")).toBe(0);
    expect(selectedIndex(["a", "b"], null)).toBe(0);
  });

  it("smoke_ui_enter_needs_choice_without_matches", () => {
    // D-13: without window matches or a search, Enter right after opening fills nothing.
    const entries = ["first", "second"];
    expect(enterTarget(entries, 0, { chosen: false, hasMatches: false, searching: false })).toBeNull();
    expect(enterTarget(entries, 0, { chosen: true, hasMatches: false, searching: false })).toBe("first");
    expect(enterTarget(entries, 0, { chosen: false, hasMatches: true, searching: false })).toBe("first");
    expect(enterTarget(entries, 1, { chosen: false, hasMatches: false, searching: true })).toBe("second");
    expect(enterTarget([], 0, { chosen: true, hasMatches: true, searching: true })).toBeNull();
  });

  it("smoke_ui_folder_parent_excludes_descendants", () => {
    // D-16: a folder cannot be moved below itself.
    const folders = [
      { id: "a", parentId: null, kind: "folder" },
      { id: "b", parentId: "a", kind: "folder" },
      { id: "c", parentId: "b", kind: "folder" },
      { id: "d", parentId: null, kind: "folder" },
      { id: "e", parentId: "a", kind: "entry" },
    ];
    expect([...folderDescendants(folders, "a")].sort()).toEqual(["b", "c"]);
    expect(folderDescendants(folders, "d").size).toBe(0);
  });
});

describe("choice after a reload", () => {
  it("smoke_ui_vanished_choice_is_no_choice", () => {
    expect(choiceStands(["a", "b"], "b", true)).toBe(true);
    // The chosen row was removed by a sync: Enter must not fill the first row instead.
    expect(choiceStands(["a", "c"], "b", true)).toBe(false);
    expect(choiceStands(["a", "b"], "a", false)).toBe(false);
  });
});
