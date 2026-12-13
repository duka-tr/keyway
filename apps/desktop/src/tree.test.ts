import { describe, expect, it } from "vitest";
import type { ItemDto } from "./api";
import { RETURN_TO_LIST_MS, entryCounts, groupItems, leaveOnReturn, listRows, treeOrder, vaultTabs } from "./components/MainView";
import { choiceOf, includedUnits, scopeFor, seesAll } from "./components/SharingWindow";
import { rulesToSave } from "./components/Editors";
import { ruleLabel } from "./model";

function item(id: string, kind: ItemDto["kind"], parentId: string | null): ItemDto {
  return {
    id, kind, name: id, parentId, path: [], template: null, fields: [], notes: null,
    secretPolicy: "store", secretKeys: [], windowRules: [], autoType: "standard", vault: null, canEdit: true,
  };
}

describe("tree order", () => {
  it("smoke_ui_tree_order_nests_children", () => {
    const items = [item("sap", "folder", null), item("acme", "folder", "sap"), item("dev", "entry", "acme"),
      item("loose", "entry", null)];
    expect(treeOrder(items).map((r) => `${r.depth}:${r.item.id}`)).toEqual(["0:sap", "1:acme", "2:dev", "0:loose"]);
  });

  it("ignores cycles and orphans safely", () => {
    const items = [item("a", "folder", "b"), item("b", "folder", "a")];
    expect(treeOrder(items)).toEqual([]);
  });
});

describe("collapsing", () => {
  it("smoke_ui_collapsed_folders_hide_their_contents", () => {
    const items = [item("xxx", "folder", null), item("x1", "folder", "xxx"), item("a", "entry", "x1"),
      item("b", "entry", "xxx"), item("loose", "entry", null)];
    const keys = (collapsed: string[], showTree = true) =>
      listRows("", [], items, [], new Set(collapsed), showTree).map((r) => r.key);
    expect(keys([])).toEqual(["xxx", "x1", "a", "b", "loose"]);
    expect(keys(["x1"])).toEqual(["xxx", "x1", "b", "loose"]);
    expect(keys(["xxx"])).toEqual(["xxx", "loose"]);
    expect(keys([], false)).toEqual([]);
    // Searching ignores collapsed folders.
    expect(listRows("a", [items[2] as ItemDto], items, [], new Set(["xxx"])).map((r) => r.key)).toEqual(["a"]);
    // Counts include sub-folders.
    expect(entryCounts(items).get("xxx")).toBe(2);
    expect(entryCounts(items).get("x1")).toBe(1);
  });
});

describe("window matching", () => {
  it("smoke_ui_window_matches_listed_first", () => {
    const abd = item("abd", "entry", "acme");
    const qas = item("qas", "entry", "acme");
    const items = [item("acme", "folder", null), abd, qas];
    const rows = listRows("", [], items, [abd]);
    expect(rows.map((r) => r.key)).toEqual(["window-abd", "acme", "abd", "qas"]);
    // Searching replaces both the matches and the tree.
    expect(listRows("qas", [qas], items, [abd]).map((r) => r.key)).toEqual(["qas"]);
  });

  it("smoke_ui_window_rules_trimmed_and_blank_rows_dropped", () => {
    expect(rulesToSave([
      { process: " saplogon.exe ", title: "" },
      { process: "", title: "  " },
      { process: "", title: "ABD*" },
    ])).toEqual([{ process: "saplogon.exe", title: null }, { process: null, title: "ABD*" }]);
  });
});

describe("window rule labels", () => {
  const t = (id: string, args?: Record<string, string>) => `${id}:${args?.sid ?? ""}`;
  it("smoke_ui_sap_rules_shown_as_system", () => {
    expect(ruleLabel({ process: "saplogon.exe", title: "TST*" }, t)).toBe("editor-window-sap:TST");
    expect(ruleLabel({ process: "SAPLOGON", title: "FSL*" }, t)).toBe("editor-window-sap:FSL");
    expect(ruleLabel({ process: "saplogon.exe", title: "TST(1)/000" }, t)).toBe("saplogon.exe · TST(1)/000");
    expect(ruleLabel({ process: null, title: "Portal" }, t)).toBe("Portal");
  });
});

describe("shared vaults", () => {
  it("smoke_ui_vault_tabs_group_items", () => {
    const personal = item("p", "entry", null);
    const unit = { ...item("u", "folder", null), vault: "v1" };
    const shared = { ...item("s", "entry", "u"), vault: "v1" };
    const top = { ...item("t", "entry", null), vault: "v1" };
    const all = [personal, unit, shared, top];
    const vaults = [{ id: "v1", name: "Ekip" }];
    // Without shared vaults nothing changes.
    expect(groupItems([personal], [], "all", "Kişisel")).toEqual([personal]);
    // "All": each vault under its heading, top-level items moved under it.
    const keys = treeOrder(groupItems(all, vaults, "all", "Kişisel")).map((r) => `${r.depth}:${r.item.id}`);
    expect(keys).toEqual(["0:vault:personal", "1:p", "0:vault:v1", "1:u", "2:s", "1:t"]);
    // One tab: only that vault, no heading.
    expect(groupItems(all, vaults, "personal", "Kişisel").map((i) => i.id)).toEqual(["p"]);
    expect(groupItems(all, vaults, "v1", "Kişisel").map((i) => i.id)).toEqual(["u", "s", "t"]);
  });

  it("smoke_ui_vault_tabs_only_for_vaults_in_use", () => {
    const personal = item("p", "entry", null);
    const unit = { ...item("u", "folder", null), vault: "v1" };
    const one = [{ id: "v1", name: "Ekip" }];
    const two = [...one, { id: "v2", name: "Diğer" }];
    const ids = (tabs: { id: string }[]) => tabs.map((x) => x.id);
    expect(ids(vaultTabs([personal], [], "Tümü", "Kişisel"))).toEqual([]);
    expect(ids(vaultTabs([personal, unit], one, "Tümü", "Kişisel"))).toEqual(["all", "personal", "v1"]);
    // An empty personal vault gets no tab; a single vault in use needs no tabs at all.
    expect(ids(vaultTabs([unit], one, "Tümü", "Kişisel"))).toEqual([]);
    expect(ids(vaultTabs([unit], two, "Tümü", "Kişisel"))).toEqual(["all", "v1", "v2"]);
    // ... and no heading folder either.
    expect(groupItems([unit], one, "all", "Kişisel").map((i) => i.id)).toEqual(["u"]);
  });

  it("smoke_ui_member_scope_editing", () => {
    expect(includedUnits({ kind: "all", units: [] }, ["a", "b"])).toEqual(["a", "b"]);
    expect(includedUnits({ kind: "allExcept", units: ["b", "gone"] }, ["a", "b"])).toEqual(["a"]);
    expect(includedUnits({ kind: "only", units: ["a", "gone"] }, ["a", "b"])).toEqual(["a"]);
    // "All folders" includes future ones; choosing folders never does, even all of them.
    expect(scopeFor("all", ["a"])).toEqual({ kind: "all", units: [] });
    expect(scopeFor("only", ["b", "a"])).toEqual({ kind: "only", units: ["a", "b"] });
    expect(scopeFor("only", [])).toEqual({ kind: "only", units: [] });
    // An earlier "all except" scope opens as a choice of the folders it reaches now.
    expect(choiceOf({ kind: "allExcept", units: ["b"] }, ["a", "b"])).toEqual({ mode: "only", included: ["a"] });
    expect(choiceOf({ kind: "all", units: [] }, ["a"])).toEqual({ mode: "all", included: ["a"] });
    // Admins and organizers always see every folder.
    expect([seesAll("viewer"), seesAll("editor"), seesAll("organiser"), seesAll("admin")]).toEqual([false, false, true, true]);
  });
});

describe("panel return", () => {
  it("smoke_ui_settings_left_after_idle", () => {
    const later = RETURN_TO_LIST_MS + 1;
    expect(leaveOnReturn({ kind: "settings" }, later)).toBe(true);
    expect(leaveOnReturn({ kind: "export" }, later)).toBe(true);
    expect(leaveOnReturn({ kind: "settings" }, 5_000)).toBe(false);
    // Editors may hold unsaved input: they stay.
    expect(leaveOnReturn({ kind: "entry" }, later)).toBe(false);
    expect(leaveOnReturn({ kind: "folder" }, later)).toBe(false);
    expect(leaveOnReturn(null, later)).toBe(false);
  });
});
