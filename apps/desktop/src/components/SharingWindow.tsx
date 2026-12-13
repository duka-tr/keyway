// The sharing window (ADR 0017): members, invites, report and settings of one shared
// vault. A separate, normal window; everything happens through the core, which holds
// the keys. Viewers see the member list only.

import { useCallback, useEffect, useState, type FormEvent } from "react";
import { api, errorCode, roleAtLeast, ROLES, type Role, type ScopeDto, type SharedDetail, type SharedMember, type ReportLine } from "../api";
import { useApp } from "../context";
import { LEAVE_LOCALLY } from "../model";
import { Icon } from "./Icon";
import { Logo } from "./Logo";
import { NewPasswordFields, useNewPassword } from "./NewPassword";

type Tab = "members" | "invites" | "report" | "vault";

/** Existing units a scope includes ("All" and "all except" include future ones too). */
export function includedUnits(scope: ScopeDto, all: string[]): string[] {
  if (scope.kind === "all") return [...all];
  if (scope.kind === "allExcept") return all.filter((u) => !scope.units.includes(u));
  return all.filter((u) => scope.units.includes(u));
}

/**
 * The scope for a choice: every folder, now and later; or only the folders chosen, so
 * new folders reach nobody unasked (decided 2026-12-12). "All except" is no longer
 * offered: it silently gave restricted members every new folder.
 */
export function scopeFor(mode: "all" | "only", included: string[]): ScopeDto {
  return mode === "all" ? { kind: "all", units: [] } : { kind: "only", units: [...included].sort() };
}

/** Admins and organizers always see every folder. */
export const seesAll = (role: Role) => roleAtLeast(role, "organiser");

interface ScopeChoice {
  mode: "all" | "only";
  included: string[];
}

export function choiceOf(scope: ScopeDto, all: string[]): ScopeChoice {
  return { mode: scope.kind === "all" ? "all" : "only", included: includedUnits(scope, all) };
}

function ScopeChooser({ units, choice, legacy, disabled, onChange }: {
  units: { id: string; name: string }[];
  choice: ScopeChoice;
  /** The member has an "all except" scope from an earlier version. */
  legacy?: boolean;
  disabled?: boolean;
  onChange: (choice: ScopeChoice) => void;
}) {
  const { t } = useApp();
  return (
    <div className="scope-chooser" role="radiogroup" aria-label={t("sharing-folders")}>
      <label className="check">
        <input type="radio" checked={choice.mode === "all"} disabled={disabled}
          onChange={() => onChange({ ...choice, mode: "all" })} />
        <span>{t("sharing-scope-mode-all")}</span>
      </label>
      <label className="check">
        <input type="radio" checked={choice.mode === "only"} disabled={disabled}
          onChange={() => onChange({ ...choice, mode: "only" })} />
        <span>{t("sharing-scope-mode-only")}</span>
      </label>
      {choice.mode === "only" && (
        <>
          {legacy && <p className="notice">{t("sharing-scope-legacy")}</p>}
          {units.length === 0 ? (
            <p className="hint">{t("sharing-no-folders")}</p>
          ) : (
            <div className="unit-list">
              {units.map((u) => (
                <label key={u.id} className="check small">
                  <input type="checkbox" checked={choice.included.includes(u.id)} disabled={disabled}
                    onChange={(e) => onChange({
                      ...choice,
                      included: e.target.checked
                        ? [...choice.included, u.id]
                        : choice.included.filter((x) => x !== u.id),
                    })} />
                  <span>{u.name}</span>
                </label>
              ))}
            </div>
          )}
          {units.length !== 0 && choice.included.length === 0 && <p className="hint">{t("sharing-scope-none")}</p>}
        </>
      )}
    </div>
  );
}

export function CodeBox({ code }: { code: string }) {
  const { t, toast, errorText, status } = useApp();
  return (
    <div className="code-box">
      <code translate="no">{code}</code>
      <button type="button" className="secondary" onClick={() => {
        api.copyCode(code)
          .then(() => toast(t("toast-copied", { seconds: status.clipboardClearSeconds })))
          .catch((err) => toast(errorText(errorCode(err))));
      }}>
        <Icon name="copy" size={14} /> {t("sharing-copy-code")}
      </button>
    </div>
  );
}

function MemberRow({ vault, member, units, admin, onChanged }: {
  vault: string;
  member: SharedMember;
  units: { id: string; name: string }[];
  admin: boolean;
  onChanged: (message: string, exposed?: string[]) => void;
}) {
  const { t, errorText, ask } = useApp();
  const allUnits = units.map((u) => u.id);
  const [open, setOpen] = useState(false);
  const [choice, setChoice] = useState(() => choiceOf(member.scope, allUnits));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // Organizers with a narrower scope (made by an earlier version) can still be fixed.
  const fixed = seesAll(member.role) && member.scope.kind === "all";

  async function run(action: () => Promise<unknown>, message: string) {
    setBusy(true);
    setError(null);
    try {
      const result = await action();
      onChanged(message, Array.isArray(result) ? (result as string[]) : undefined);
    } catch (err) {
      setError(errorText(errorCode(err)));
    } finally {
      setBusy(false);
    }
  }

  async function remove() {
    if (await ask({
      title: t("sharing-remove"),
      message: t("sharing-remove-confirm", { name: member.name ?? t("sharing-unnamed") }),
      confirm: t("sharing-remove-submit"),
    })) {
      await run(() => api.removeMember(vault, member.id), t("toast-member-removed"));
    }
  }

  // Making someone an admin opens every folder to them, and they can remove you.
  async function changeRole(role: Role) {
    if (role === "admin" && !(await ask({
      title: t("sharing-make-admin-title"),
      message: t("sharing-make-admin-confirm", { name: member.name ?? t("sharing-unnamed") }),
      confirm: t("sharing-make-admin-submit"),
    }))) return;
    await run(() => api.setMemberRole(vault, member.id, role), t("toast-saved"));
  }

  const summary = member.scope.kind === "all"
    ? t("sharing-scope-all")
    : member.scope.kind === "allExcept"
      ? t("sharing-scope-excluded", { count: units.length - includedUnits(member.scope, allUnits).length })
      : t("sharing-scope-only", { count: includedUnits(member.scope, allUnits).length });

  const name = (
    <span className="member-name">
      <strong>{member.name ?? t("sharing-unnamed")}</strong>
      {member.me && <span className="badge">{t("sharing-you")}</span>}
    </span>
  );

  // Members who are not admins see who shares the vault, not others' roles or folders:
  // their copy holds only their own folders, so "All folders" would not be true for
  // anybody else (field test 2026-12-12). Their own role is in the window's subtitle.
  if (!admin) {
    return (
      <li className="member">
        <div className="member-main">{name}</div>
      </li>
    );
  }

  return (
    <li className="member">
      {/* Fixed columns, so role, folders and remove line up on every row. */}
      <div className="member-main member-grid">
        {name}
        <select value={member.role} disabled={busy} aria-label={t("sharing-role")}
          onChange={(e) => void changeRole(e.target.value as Role)}>
          {ROLES.map((r) => <option key={r} value={r}>{t(`role-${r}`)}</option>)}
        </select>
        <button type="button" className="link member-scope-toggle" disabled={fixed} aria-expanded={open}
          onClick={() => setOpen((o) => !o)}>
          {summary}
        </button>
        {member.me ? (
          <span aria-hidden="true" />
        ) : (
          <button type="button" className="icon small danger-icon" title={t("sharing-remove")} aria-label={t("sharing-remove")}
            disabled={busy}
            onClick={() => void remove()}>
            <Icon name="close" size={14} />
          </button>
        )}
      </div>
      {open && !fixed && (
        <div className="member-scope">
          <ScopeChooser units={units} choice={choice} legacy={member.scope.kind === "allExcept"} disabled={busy}
            onChange={setChoice} />
          <div className="actions-end">
            <button type="button" className="secondary" disabled={busy}
              onClick={() => void run(() => api.setMemberScope(vault, member.id, scopeFor(choice.mode, choice.included)), t("toast-saved"))}>
              {t("editor-save")}
            </button>
          </div>
        </div>
      )}
      {busy && <p className="hint working" role="status">{t("sharing-working")}</p>}
      {error && <p className="error" role="alert">{error}</p>}
    </li>
  );
}

function InvitesTab({ detail, onChanged }: { detail: SharedDetail; onChanged: (message: string) => void }) {
  const { t, errorText } = useApp();
  const vault = detail.vault.id;
  const [name, setName] = useState("");
  const [role, setRole] = useState<Role>("viewer");
  // New invites start with no folder: access is given on purpose (decided 2026-12-12).
  const [choice, setChoice] = useState<ScopeChoice>({ mode: "only", included: [] });
  const [days, setDays] = useState(7);
  const [code, setCode] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function create(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const scope = seesAll(role) ? scopeFor("all", []) : scopeFor(choice.mode, choice.included);
      setCode(await api.inviteMember(vault, name, role, scope, days));
      setName("");
      onChanged(t("toast-invite-created"));
    } catch (err) {
      setError(errorText(errorCode(err)));
    } finally {
      setBusy(false);
    }
  }

  const pending = detail.invites.filter((i) => i.status === "pending");
  return (
    <div className="sharing-tab">
      <form className="settings-section" onSubmit={create}>
        <h2>{t("sharing-invite-title")}</h2>
        <p className="hint">{t("sharing-invite-hint")}</p>
        <div className="row">
          <label className="field">
            <span>{t("sharing-invite-name")}</span>
            <input value={name} onChange={(e) => setName(e.target.value)} />
          </label>
          <label className="field">
            <span>{t("sharing-role")}</span>
            <select value={role} onChange={(e) => setRole(e.target.value as Role)}>
              {ROLES.map((r) => <option key={r} value={r}>{t(`role-${r}`)}</option>)}
            </select>
          </label>
          <label className="field">
            <span>{t("sharing-invite-days")}</span>
            <select value={days} onChange={(e) => setDays(Number(e.target.value))}>
              {[1, 7, 30].map((d) => <option key={d} value={d}>{t("sharing-days", { count: d })}</option>)}
            </select>
          </label>
        </div>
        <p className="hint">{t(`role-${role}-hint`)}</p>
        <span className="label">{t("sharing-folders")}</span>
        {seesAll(role) ? (
          <p className="hint">{t("sharing-scope-role-all")}</p>
        ) : (
          <ScopeChooser units={detail.units} choice={choice} onChange={setChoice} />
        )}
        {error && <p className="error" role="alert">{error}</p>}
        <div className="actions-end">
          <button type="submit" className="primary" disabled={busy || !name.trim()}>{t("sharing-invite-create")}</button>
        </div>
        {code && (
          <>
            <p className="notice">{t("sharing-code-hint")}</p>
            <CodeBox code={code} />
          </>
        )}
      </form>
      <section className="settings-section">
        <h2>{t("sharing-pending-title")}</h2>
        {pending.length === 0 && <p className="hint">{t("sharing-pending-none")}</p>}
        <ul className="plain-list">
          {pending.map((i) => (
            <li key={i.id} className="with-button">
              <span className="grow">
                {t("sharing-invite-line", {
                  name: i.name ?? t("sharing-unnamed"),
                  role: t(`role-${i.role}`),
                  date: new Date(i.expires * 1000).toLocaleDateString(),
                })}
              </span>
              <button type="button" className="secondary" onClick={() => {
                api.revokeInvite(vault, i.id)
                  .then(() => onChanged(t("toast-invite-revoked")))
                  .catch((err) => setError(errorText(errorCode(err))));
              }}>{t("sharing-revoke")}</button>
            </li>
          ))}
        </ul>
      </section>
    </div>
  );
}

function ReportTab({ vault }: { vault: string }) {
  const { t, errorText } = useApp();
  const [lines, setLines] = useState<ReportLine[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    api.sharedReport(vault).then((l) => setLines([...l].reverse())).catch((err) => setError(errorText(errorCode(err))));
  }, [vault, errorText]);
  if (error) return <p className="error" role="alert">{error}</p>;
  if (!lines) return <p className="hint">{t("sharing-loading")}</p>;
  if (lines.length === 0) return <p className="hint">{t("sharing-report-empty")}</p>;
  return (
    <table className="report">
      <thead>
        <tr>
          <th>{t("sharing-report-time")}</th>
          <th>{t("sharing-report-who")}</th>
          <th>{t("sharing-report-what")}</th>
        </tr>
      </thead>
      <tbody>
        {lines.map((l, i) => (
          <tr key={i}>
            <td>{new Date(l.time * 1000).toLocaleString()}</td>
            <td>{l.author}</td>
            <td>{t(`report-${l.action}`, { item: l.item ?? t("sharing-report-unknown") })}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

/** Admins only: the whole vault as an encrypted package or, for handing over, as CSV. */
function ExportSection({ vault, onChanged }: { vault: string; onChanged: (message: string) => void }) {
  const { t, errorText } = useApp();
  const [open, setOpen] = useState(false);
  const [format, setFormat] = useState<"package" | "csv">("package");
  const password = useNewPassword("share");
  // Either file holds every password of the vault: the master password is needed again
  // (audit D-3).
  const [master, setMaster] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  function close() {
    password.clear();
    setMaster("");
    setError(null);
    setFormat("package");
    setOpen(false);
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    if (format === "package" && !password.check()) return;
    setBusy(true);
    try {
      const saved = format === "package"
        ? await api.exportSharedPackage(vault, master, password.value)
        : await api.exportSharedCsv(vault, master);
      if (saved) {
        close();
        onChanged(t("toast-exported"));
      }
    } catch (err) {
      setError(errorText(errorCode(err)));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form className="settings-section" onSubmit={submit}>
      <h2>{t("sharing-export-title")}</h2>
      <p className="hint">{t("sharing-export-hint")}</p>
      {open ? (
        <>
          <fieldset className="choice">
            <legend>{t("transfer-format")}</legend>
            {(["package", "csv"] as const).map((f) => (
              <label key={f} className="check">
                <input type="radio" name="format" checked={format === f} onChange={() => {
                  setFormat(f);
                  password.clear();
                  setError(null);
                }} />
                <span>{t(`transfer-format-${f}`)}</span>
              </label>
            ))}
          </fieldset>
          {format === "package" ? (
            <NewPasswordFields state={password} autoFocus label={t("transfer-share-password")}
              confirmLabel={t("transfer-share-confirm")} />
          ) : (
            <p className="warning" role="note">{t("transfer-csv-warning")}</p>
          )}
          <label className="field">
            <span>{t("transfer-master-password")}</span>
            <input type="password" autoComplete="current-password" value={master}
              onChange={(e) => setMaster(e.target.value)} />
          </label>
          {format === "package" && <p className="hint">{t("transfer-package-master-hint")}</p>}
          {error && <p className="error" role="alert">{error}</p>}
          <div className="actions-end">
            <button type="button" className="secondary" onClick={close}>
              {t("editor-cancel")}
            </button>
            <button type="submit" className="primary" disabled={busy || !master || (format === "package" && !password.value)}>{t("transfer-export-submit")}</button>
          </div>
        </>
      ) : (
        <div className="actions-end">
          <button type="button" className="secondary" onClick={() => setOpen(true)}>{t("sharing-export-open")}</button>
        </div>
      )}
    </form>
  );
}

function VaultTab({ detail, onChanged }: { detail: SharedDetail; onChanged: (message: string) => void }) {
  const { t, errorText, ask } = useApp();
  const v = detail.vault;
  const admin = v.role === "admin";
  const [name, setName] = useState(v.name);
  const [error, setError] = useState<string | null>(null);

  // Resolves to whether the action succeeded (audit D-10: nothing follows a failure).
  const attempt = (action: () => Promise<unknown>, message: string) =>
    action()
      .then(() => {
        onChanged(message);
        return true;
      })
      .catch((err) => {
        setError(errorText(errorCode(err)));
        return false;
      });

  // Leave or delete; when the server cannot be reached or refuses, offer to remove the
  // vault from this computer only (no server may trap it here).
  async function leave(del: boolean) {
    if (!(await ask({
      title: t(del ? "sharing-delete-title" : "sharing-leave"),
      message: t(del ? "sharing-delete-confirm" : "sharing-leave-confirm", { name: v.name }),
      confirm: t(del ? "sharing-delete" : "sharing-leave-submit"),
    }))) return;
    const message = t(del ? "toast-deleted" : "toast-left");
    try {
      await api.leaveSharedVault(v.id, del);
      onChanged(message);
    } catch (err) {
      const code = errorCode(err);
      if (!LEAVE_LOCALLY.includes(code)) {
        setError(errorText(code));
      } else if (await ask({
        title: t("sharing-leave-local-title"),
        message: `${errorText(code)} ${t("sharing-leave-local", { name: v.name })}`,
        confirm: t("sharing-leave-local-submit"),
      })) {
        await attempt(() => api.leaveSharedVault(v.id, del, true), message);
      }
    }
  }

  return (
    <div className="sharing-tab">
      <section className="settings-section">
        <h2>{t("sharing-vault-title")}</h2>
        <p className="hint">{t("sharing-server", { server: v.server })}</p>
        {admin && (
          <div className="with-button">
            <input className="grow" value={name} aria-label={t("sharing-vault-name")} onChange={(e) => setName(e.target.value)} />
            <button type="button" className="secondary" disabled={!name.trim() || name === v.name}
              onClick={() => void attempt(() => api.renameSharedVault(v.id, name), t("toast-saved"))}>
              {t("sharing-rename")}
            </button>
          </div>
        )}
      </section>
      {admin && <ExportSection vault={v.id} onChanged={onChanged} />}
      <section className="settings-section">
        <h2>{t("sharing-danger-title")}</h2>
        <div className="actions-end">
          {/* On success the core closes this window (the vault is gone from this device). */}
          <button type="button" className="secondary" onClick={() => void leave(false)}>{t("sharing-leave")}</button>
          {admin && (
            <button type="button" className="danger" onClick={() => void leave(true)}>{t("sharing-delete")}</button>
          )}
        </div>
      </section>
      {error && <p className="error" role="alert">{error}</p>}
    </div>
  );
}

export function SharingWindow({ vault }: { vault: string }) {
  const { t, toast, errorText } = useApp();
  const [detail, setDetail] = useState<SharedDetail | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [tab, setTab] = useState<Tab>("members");
  const [exposed, setExposed] = useState<string[] | null>(null);

  const load = useCallback(async () => {
    try {
      setDetail(await api.sharedDetail(vault));
      setError(null);
    } catch (err) {
      const code = errorCode(err);
      // The vault is gone from this device (removed, left): nothing stale stays on screen.
      if (code === "notFound") setDetail(null);
      setError(code === "notFound" ? t("sharing-gone") : errorText(code));
    }
  }, [vault, errorText, t]);

  useEffect(() => {
    void load();
    const reload = () => void load();
    window.addEventListener("kw-shared", reload);
    return () => window.removeEventListener("kw-shared", reload);
  }, [load]);

  const changed = (message: string, names?: string[]) => {
    toast(message);
    if (names) setExposed(names);
    // The operation itself has just synced this vault: the local copy is up to date.
    void load();
  };

  if (error && !detail) return <div className="sharing"><p className="error" role="alert">{error}</p></div>;
  if (!detail) return <div className="loading" aria-busy="true" />;
  const admin = detail.vault.role === "admin";
  const tabs: Tab[] = admin ? ["members", "invites", "report", "vault"] : ["members", "vault"];

  return (
    <div className="sharing">
      <header className="sharing-header">
        <Logo size={28} />
        <div className="grow">
          <h1>{detail.vault.name}</h1>
          <p className="muted">{t("sharing-subtitle", { role: t(`role-${detail.vault.role}`), count: detail.members.length })}</p>
        </div>
      </header>
      <nav className="sharing-tabs" role="tablist">
        {tabs.map((x) => (
          <button key={x} type="button" role="tab" aria-selected={tab === x} className={tab === x ? "tab active" : "tab"}
            onClick={() => setTab(x)}>{t(`sharing-tab-${x}`)}</button>
        ))}
      </nav>
      {exposed && exposed.length > 0 && (
        <div className="warning" role="status">
          <p>{t("sharing-exposed-title")}</p>
          <p>{exposed.join(", ")}</p>
          <button type="button" className="link" onClick={() => setExposed(null)}>{t("sharing-dismiss")}</button>
        </div>
      )}
      {tab === "members" && admin && detail.members.filter((m) => m.role === "admin").length === 1 && (
        <p className="warning" role="note">{t("sharing-sole-admin")}</p>
      )}
      {tab === "members" && (
        <ul className="plain-list members">
          {detail.members.map((m) => (
            <MemberRow key={`${m.id}-${m.role}-${JSON.stringify(m.scope)}`} vault={vault} member={m}
              units={detail.units} admin={admin} onChanged={changed} />
          ))}
        </ul>
      )}
      {tab === "invites" && admin && <InvitesTab detail={detail} onChanged={(m) => changed(m)} />}
      {tab === "report" && admin && <ReportTab vault={vault} />}
      {tab === "vault" && <VaultTab detail={detail} onChanged={(m) => changed(m)} />}
      {roleAtLeast(detail.vault.role, "admin") ? null : <p className="hint">{t("sharing-viewer-hint")}</p>}
    </div>
  );
}
