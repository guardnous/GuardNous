"use client";

import React, { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Bot, Check, ChevronDown, ChevronRight, ExternalLink, Loader2, Plus, Trash2, User, X } from "lucide-react";
import PageLayout from "@/components/PageLayout";
import {
  ChangeGateRule,
  checkPullRequest,
  decideGatedChange,
  getChangeGatePolicy,
  getGatedChange,
  getGatedChanges,
  resetChangeGateRules,
  saveChangeGatePolicy,
} from "@/lib/api";

/* ── Types ── */

interface Tier {
  id: string;
  label: string;
  approvals: number;
}

interface Policy {
  enabled: boolean;
  scope: string;
  default_tier: string;
  rules: ChangeGateRule[];
  status_check: string;
  tiers: Tier[];
}

interface Change {
  id: number;
  repository: string;
  pr_number: number;
  title: string | null;
  url: string | null;
  base_branch: string | null;
  head_branch: string | null;
  head_sha: string;
  author: string | null;
  author_kind: string;
  agent_name: string | null;
  tier: string;
  tier_label: string;
  tier_reasons: string[];
  required_approvals: number;
  approvals: number;
  status: string;
  status_posted: boolean;
  status_error: string | null;
  files_changed: number;
  updated_at: string | null;
  blocked_reason: string | null;
}

interface ChangeDetail extends Change {
  detection: string[];
  files: { path: string; status?: string; additions?: number; deletions?: number; tier: string; rule: string }[];
  files_truncated: boolean;
  diff: string;
  diff_truncated: boolean;
  decisions: { by: string; approve: boolean; note: string | null; head_sha: string; counts: boolean; at: string | null }[];
}

interface ApiError {
  response?: { data?: { detail?: unknown } };
}

/* ── Helpers ── */

const card = "rounded-xl border border-gray-200 bg-white dark:border-white/[0.08] dark:bg-[#0f1420]";
const inputCls =
  "w-full rounded-lg border border-gray-300 bg-white px-3 py-2 text-sm text-gray-900 placeholder-gray-400 focus:border-blue-500 focus:outline-none dark:border-white/[0.08] dark:bg-[#161c2b] dark:text-gray-100 dark:placeholder-gray-500";
const labelCls = "mb-1 block text-xs font-medium text-gray-600 dark:text-gray-400";
const muted = "text-gray-600 dark:text-gray-400";
const heading = "text-sm font-semibold text-gray-900 dark:text-gray-100";
const strong = "text-gray-900 dark:text-gray-100";

const STATUS_TEXT: Record<string, string> = {
  pending: "Waiting for approval",
  approved: "Approved",
  auto_approved: "No approval needed",
  rejected: "Rejected",
  merged: "Merged",
  closed: "Closed",
};
const STATUS_TONE: Record<string, string> = {
  pending: "bg-amber-100 text-amber-900 dark:bg-amber-900/30 dark:text-amber-200",
  approved: "bg-emerald-100 text-emerald-900 dark:bg-emerald-900/30 dark:text-emerald-200",
  auto_approved: "bg-emerald-100 text-emerald-900 dark:bg-emerald-900/30 dark:text-emerald-200",
  rejected: "bg-red-100 text-red-900 dark:bg-red-900/30 dark:text-red-200",
  merged: "bg-gray-200 text-gray-800 dark:bg-white/[0.08] dark:text-gray-300",
  closed: "bg-gray-200 text-gray-800 dark:bg-white/[0.08] dark:text-gray-300",
};
const TABS = [
  { id: "pending", label: "Waiting" },
  { id: "approved", label: "Approved" },
  { id: "rejected", label: "Rejected" },
  { id: "all", label: "All" },
];

function formatTime(value: string | null): string {
  return value ? new Date(value).toLocaleString() : "—";
}

function errorText(err: unknown, fallback: string): string {
  const detail = (err as ApiError)?.response?.data?.detail;
  return typeof detail === "string" ? detail : fallback;
}

function writtenBy(change: Change): string {
  if (change.author_kind === "agent") return `AI agent: ${change.agent_name}`;
  if (change.author_kind === "automation") return `Bot: ${change.agent_name}`;
  return change.author ?? "Unknown";
}

function Diff({ text }: { text: string }) {
  return (
    <pre className="mt-2 max-h-[28rem] overflow-auto rounded-lg bg-gray-100 p-3 text-[11px] leading-relaxed dark:bg-black/30">
      {text.split("\n").map((line, i) => {
        const tone = line.startsWith("+") && !line.startsWith("+++")
          ? "text-emerald-800 dark:text-emerald-300"
          : line.startsWith("-") && !line.startsWith("---")
            ? "text-red-800 dark:text-red-300"
            : line.startsWith("diff --git") || line.startsWith("@@")
              ? "font-semibold text-blue-800 dark:text-blue-300"
              : "text-gray-800 dark:text-gray-300";
        return <span key={i} className={`block ${tone}`}>{line || " "}</span>;
      })}
    </pre>
  );
}

/* ── One change ── */

function ChangeDetailPanel({ id }: { id: number }) {
  const queryClient = useQueryClient();
  const [note, setNote] = useState("");
  const { data, isLoading, isError } = useQuery<ChangeDetail>({ queryKey: ["gated-change", id], queryFn: () => getGatedChange(id) });
  const refresh = () => {
    queryClient.invalidateQueries({ queryKey: ["gated-changes"] });
    queryClient.invalidateQueries({ queryKey: ["gated-change", id] });
  };
  const decide = useMutation({
    mutationFn: (approve: boolean) => decideGatedChange(id, { approve, note: note.trim() }),
    onSuccess: () => { setNote(""); refresh(); },
  });
  const recheck = useMutation({
    mutationFn: () => checkPullRequest({ repository: data!.repository, pr_number: data!.pr_number }),
    onSuccess: refresh,
  });

  if (isLoading) return <p className={`px-4 pb-4 text-sm ${muted}`}>Loading…</p>;
  if (isError || !data) return <p className="px-4 pb-4 text-sm text-red-700 dark:text-red-300">This change could not be loaded.</p>;
  const pending = data.status === "pending";

  return (
    <div className="space-y-4 border-t border-gray-200 px-4 py-4 dark:border-white/[0.06]">
      {data.status_error && (
        <p className="rounded-lg border border-red-300 bg-red-50 px-3 py-2 text-xs text-red-800 dark:border-red-800/50 dark:bg-red-900/20 dark:text-red-200">
          {data.status_error}
        </p>
      )}
      <div className="grid gap-4 md:grid-cols-2">
        <div>
          <h4 className={`text-xs font-semibold ${strong}`}>Why this counts as written by {data.author_kind === "human" ? "this person" : "an agent"}</h4>
          <ul className={`mt-1 list-disc space-y-0.5 pl-5 text-xs ${muted}`}>
            {data.detection.map((line, i) => <li key={i}>{line}</li>)}
          </ul>
        </div>
        <div>
          <h4 className={`text-xs font-semibold ${strong}`}>Why it needs {data.tier_label}</h4>
          <ul className={`mt-1 list-disc space-y-0.5 pl-5 text-xs ${muted}`}>
            {data.tier_reasons.map((line, i) => <li key={i}>{line}</li>)}
          </ul>
        </div>
      </div>

      <details open={pending}>
        <summary className={`cursor-pointer text-xs font-semibold ${strong}`}>
          Exactly what changes: {data.files.length} file{data.files.length === 1 ? "" : "s"}, commit {data.head_sha.slice(0, 7)}
        </summary>
        <ul className="mt-2 space-y-0.5 text-xs">
          {data.files.map((file) => (
            <li key={file.path} className="flex flex-wrap items-baseline gap-x-2">
              <code className={strong}>{file.path}</code>
              <span className={muted}>
                {file.status ?? "changed"}
                {file.additions != null ? ` +${file.additions}` : ""}{file.deletions != null ? ` −${file.deletions}` : ""}
                {file.rule ? ` · ${file.rule}` : ""}
              </span>
            </li>
          ))}
        </ul>
        {(data.files_truncated || data.diff_truncated) && (
          <p className="mt-2 text-xs text-amber-800 dark:text-amber-300">
            This change is too large to show in full here. Read the rest on GitHub before deciding.
          </p>
        )}
        {data.diff && <Diff text={data.diff} />}
      </details>

      {data.decisions.length > 0 && (
        <div>
          <h4 className={`text-xs font-semibold ${strong}`}>Decisions</h4>
          <ul className={`mt-1 space-y-0.5 text-xs ${muted}`}>
            {data.decisions.map((d, i) => (
              <li key={i}>
                {d.approve ? "Approved" : "Rejected"} by {d.by} on {formatTime(d.at)}, commit {d.head_sha.slice(0, 7)}
                {d.note ? ` — ${d.note}` : ""}
                {!d.counts ? " (for earlier commits; no longer counts)" : ""}
              </li>
            ))}
          </ul>
        </div>
      )}

      {pending && !data.blocked_reason && (
        <div className="flex flex-wrap items-center gap-2">
          <input className={`${inputCls} max-w-sm`} placeholder="Note (required to reject)" aria-label="Decision note"
            value={note} onChange={(e) => setNote(e.target.value)} />
          <button type="button" disabled={decide.isPending} onClick={() => decide.mutate(true)}
            className="inline-flex items-center gap-1 rounded-lg bg-emerald-700 px-3 py-2 text-xs font-medium text-white hover:bg-emerald-800 disabled:opacity-50">
            <Check className="h-3.5 w-3.5" /> Approve these commits
          </button>
          <button type="button" disabled={decide.isPending || !note.trim()} onClick={() => decide.mutate(false)}
            className="inline-flex items-center gap-1 rounded-lg border border-red-300 px-3 py-2 text-xs font-medium text-red-700 hover:bg-red-50 disabled:opacity-50 dark:border-red-800/50 dark:text-red-300 dark:hover:bg-red-900/20">
            <X className="h-3.5 w-3.5" /> Reject
          </button>
        </div>
      )}
      {pending && data.blocked_reason && <p className={`text-xs ${muted}`}>{data.blocked_reason}</p>}
      {decide.isError && <p className="text-xs text-red-700 dark:text-red-300">{errorText(decide.error, "The decision could not be saved.")}</p>}

      <div className="flex flex-wrap items-center gap-3 text-xs">
        <button type="button" disabled={recheck.isPending} onClick={() => recheck.mutate()} className="text-blue-700 underline disabled:opacity-50 dark:text-blue-300">
          {recheck.isPending ? "Reading from GitHub…" : "Check again on GitHub"}
        </button>
        {recheck.isError && <span className="text-red-700 dark:text-red-300">{errorText(recheck.error, "GitHub could not be read.")}</span>}
      </div>
    </div>
  );
}

function ChangeRow({ change, open, onToggle }: { change: Change; open: boolean; onToggle: () => void }) {
  const Icon = change.author_kind === "human" ? User : Bot;
  return (
    <li className={card}>
      <div className="flex items-start gap-3 px-4 py-3">
        <button type="button" onClick={onToggle} aria-expanded={open} aria-label={open ? "Hide details" : "Show details"} className="mt-0.5 text-gray-500">
          {open ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
        </button>
        <button type="button" onClick={onToggle} className="min-w-0 flex-1 text-left">
          <p className={`truncate text-sm font-medium ${strong}`}>{change.title || `Pull request #${change.pr_number}`}</p>
          <p className={`mt-0.5 flex flex-wrap items-center gap-x-2 text-xs ${muted}`}>
            <span>{change.repository} #{change.pr_number}</span>
            <span className="inline-flex items-center gap-1"><Icon className="h-3 w-3" /> {writtenBy(change)}</span>
            <span>{change.files_changed} file{change.files_changed === 1 ? "" : "s"}</span>
            <span>into {change.base_branch ?? "?"}</span>
          </p>
        </button>
        <div className="flex shrink-0 flex-col items-end gap-1">
          <span className={`rounded-full px-2 py-0.5 text-[11px] font-medium ${STATUS_TONE[change.status] ?? STATUS_TONE.closed}`}>
            {STATUS_TEXT[change.status] ?? change.status}
            {change.status === "pending" ? ` (${change.approvals} of ${change.required_approvals})` : ""}
          </span>
          <span className={`text-[11px] ${muted}`}>Needs {change.tier_label}</span>
        </div>
        {change.url && (
          <a href={change.url} target="_blank" rel="noopener noreferrer" aria-label="Open on GitHub" className="mt-0.5 text-gray-500 hover:text-blue-700 dark:hover:text-blue-300">
            <ExternalLink className="h-4 w-4" />
          </a>
        )}
      </div>
      {!change.status_posted && change.status_error && !open && (
        <p className="px-4 pb-3 text-xs text-red-700 dark:text-red-300">{change.status_error}</p>
      )}
      {open && <ChangeDetailPanel id={change.id} />}
    </li>
  );
}

/* ── Policy ── */

function PolicyEditor({ policy }: { policy: Policy }) {
  const queryClient = useQueryClient();
  const [draft, setDraft] = useState({ enabled: policy.enabled, scope: policy.scope, default_tier: policy.default_tier, rules: policy.rules });
  useEffect(() => {
    setDraft({ enabled: policy.enabled, scope: policy.scope, default_tier: policy.default_tier, rules: policy.rules });
  }, [policy]);
  const done = (data: Policy) => queryClient.setQueryData(["change-gate-policy"], data);
  const save = useMutation({ mutationFn: () => saveChangeGatePolicy(draft), onSuccess: done });
  const reset = useMutation({ mutationFn: resetChangeGateRules, onSuccess: done });
  const setRule = (index: number, patch: Partial<ChangeGateRule>) =>
    setDraft({ ...draft, rules: draft.rules.map((r, i) => (i === index ? { ...r, ...patch } : r)) });
  const changed = JSON.stringify(draft) !== JSON.stringify({
    enabled: policy.enabled, scope: policy.scope, default_tier: policy.default_tier, rules: policy.rules,
  });

  return (
    <div className="space-y-5">
      <div className="grid gap-4 md:grid-cols-3">
        <label className="flex items-start gap-2 text-sm">
          <input type="checkbox" className="mt-1" checked={draft.enabled} onChange={(e) => setDraft({ ...draft, enabled: e.target.checked })} />
          <span>
            <span className={`font-medium ${strong}`}>Gate pull requests</span>
            <span className={`block text-xs ${muted}`}>Applies to connected GitHub repositories.</span>
          </span>
        </label>
        <div>
          <label className={labelCls} htmlFor="gate-scope">Which pull requests</label>
          <select id="gate-scope" className={inputCls} value={draft.scope} onChange={(e) => setDraft({ ...draft, scope: e.target.value })}>
            <option value="agents">Written by AI agents and bots</option>
            <option value="all">All, including people&apos;s</option>
          </select>
        </div>
        <div>
          <label className={labelCls} htmlFor="gate-default">Files no rule matches need</label>
          <select id="gate-default" className={inputCls} value={draft.default_tier} onChange={(e) => setDraft({ ...draft, default_tier: e.target.value })}>
            {policy.tiers.map((t) => <option key={t.id} value={t.id}>{t.label}</option>)}
          </select>
        </div>
      </div>

      <div>
        <h3 className={heading}>Rules</h3>
        <p className={`mt-1 text-xs ${muted}`}>
          Each file gets the strictest rule that matches it, and the pull request gets the strictest of its files.
          In a path, <code>*</code> stays inside one folder and <code>**</code> crosses folders.
        </p>
        <ul className="mt-3 space-y-3">
          {draft.rules.map((rule, index) => (
            <li key={index} className="rounded-lg border border-gray-200 p-3 dark:border-white/[0.08]">
              <div className="flex flex-wrap items-center gap-2">
                <input className={`${inputCls} max-w-xs`} aria-label="Rule name" value={rule.name} onChange={(e) => setRule(index, { name: e.target.value })} />
                <select className={`${inputCls} max-w-[11rem]`} aria-label="Approval needed" value={rule.tier} onChange={(e) => setRule(index, { tier: e.target.value })}>
                  {policy.tiers.map((t) => <option key={t.id} value={t.id}>{t.label}</option>)}
                </select>
                <button type="button" aria-label={`Remove rule ${rule.name}`} onClick={() => setDraft({ ...draft, rules: draft.rules.filter((_, i) => i !== index) })}
                  className="ml-auto text-gray-500 hover:text-red-700 dark:hover:text-red-300">
                  <Trash2 className="h-4 w-4" />
                </button>
              </div>
              <textarea className={`${inputCls} mt-2 font-mono text-xs`} rows={Math.min(6, Math.max(2, rule.paths.length))} aria-label={`Paths of ${rule.name}`}
                placeholder="One path per line, e.g. **/*.tf" value={rule.paths.join("\n")}
                onChange={(e) => setRule(index, { paths: e.target.value.split("\n") })} />
            </li>
          ))}
        </ul>
        <button type="button" onClick={() => setDraft({ ...draft, rules: [...draft.rules, { name: "New rule", tier: "review", paths: [] }] })}
          className="mt-3 inline-flex items-center gap-1 text-xs text-blue-700 underline dark:text-blue-300">
          <Plus className="h-3.5 w-3.5" /> Add a rule
        </button>
      </div>

      <div className="flex flex-wrap items-center gap-3">
        <button type="button" disabled={!changed || save.isPending} onClick={() => save.mutate()}
          className="inline-flex items-center gap-2 rounded-lg bg-blue-700 px-4 py-2 text-sm font-medium text-white hover:bg-blue-800 disabled:opacity-50">
          {save.isPending && <Loader2 className="h-4 w-4 animate-spin" />} Save policy
        </button>
        <button type="button" disabled={reset.isPending} onClick={() => reset.mutate()} className="text-xs text-blue-700 underline disabled:opacity-50 dark:text-blue-300">
          Put the built-in rules back
        </button>
        {save.isError && <span className="text-xs text-red-700 dark:text-red-300">{errorText(save.error, "The policy could not be saved.")}</span>}
        {save.isSuccess && !changed && <span className={`text-xs ${muted}`}>Saved.</span>}
      </div>

      <div className="rounded-lg border border-amber-300 bg-amber-50/60 p-3 text-xs text-gray-800 dark:border-amber-800/40 dark:bg-amber-900/10 dark:text-gray-200">
        <p className="font-semibold">To make GitHub block the merge</p>
        <p className="mt-1">
          GuardNous reports each decision as the status check <code>{policy.status_check}</code> on the pull request. GitHub only
          blocks merging when the branch protection rule (or ruleset) of the target branch requires that check. Without that rule,
          the check is shown but a pull request can still be merged.
        </p>
      </div>
    </div>
  );
}

/* ── Page ── */

export default function ChangeApprovalsPage() {
  const queryClient = useQueryClient();
  const [tab, setTab] = useState("pending");
  const [openId, setOpenId] = useState<number | null>(null);
  const [showPolicy, setShowPolicy] = useState(false);
  const [repository, setRepository] = useState("");
  const [prNumber, setPrNumber] = useState("");

  useEffect(() => {
    const linked = Number(new URLSearchParams(window.location.search).get("change"));
    if (linked) {
      setTab("all");
      setOpenId(linked);
    }
  }, []);

  const { data: policy } = useQuery<Policy>({ queryKey: ["change-gate-policy"], queryFn: getChangeGatePolicy });
  const { data, isLoading } = useQuery<{ changes: Change[]; counts: Record<string, number> }>({
    queryKey: ["gated-changes", tab], queryFn: () => getGatedChanges(tab), refetchInterval: 15000,
  });
  const check = useMutation({
    mutationFn: () => checkPullRequest({ repository: repository.trim(), pr_number: Number(prNumber) }),
    onSuccess: (result: { change_id?: number }) => {
      queryClient.invalidateQueries({ queryKey: ["gated-changes"] });
      if (result.change_id) {
        setTab("all");
        setOpenId(result.change_id);
      }
    },
  });
  const changes = data?.changes ?? [];
  const waiting = data?.counts?.pending ?? 0;

  return (
    <PageLayout title="Change Approvals" subtitle="Pull requests written by AI agents wait here for a person before they can merge">
      <div className="space-y-6">
        {policy && !policy.enabled && (
          <div className={`${card} p-5`}>
            <h2 className={heading}>Change approvals are switched off</h2>
            <p className={`mt-2 max-w-3xl text-sm ${muted}`}>
              When switched on, GuardNous looks at every pull request on your connected GitHub repositories. If an AI coding agent
              or a bot wrote it, the pull request waits for a person here, with the exact change shown. Documentation and tests can
              pass by themselves; infrastructure, pipelines and deployment files need two people.
            </p>
            <button type="button" onClick={() => setShowPolicy(true)} className="mt-3 text-sm text-blue-700 underline dark:text-blue-300">
              Open the policy to switch it on
            </button>
          </div>
        )}

        <section className={`${card} p-5`} aria-label="Policy">
          <button type="button" onClick={() => setShowPolicy(!showPolicy)} aria-expanded={showPolicy} className="flex w-full items-center gap-2 text-left">
            {showPolicy ? <ChevronDown className="h-4 w-4 text-gray-500" /> : <ChevronRight className="h-4 w-4 text-gray-500" />}
            <span className={heading}>Policy</span>
            {policy && (
              <span className={`text-xs ${muted}`}>
                {policy.enabled
                  ? `On · ${policy.scope === "all" ? "all pull requests" : "pull requests by AI agents and bots"} · ${policy.rules.length} rules`
                  : "Off"}
              </span>
            )}
          </button>
          {showPolicy && policy && <div className="mt-4"><PolicyEditor policy={policy} /></div>}
        </section>

        <section aria-label="Changes">
          <div className="mb-3 flex flex-wrap items-center gap-2">
            {TABS.map((t) => (
              <button key={t.id} type="button" onClick={() => setTab(t.id)} aria-pressed={tab === t.id}
                className={`rounded-lg px-3 py-1.5 text-xs font-medium ${tab === t.id
                  ? "bg-blue-700 text-white"
                  : "border border-gray-300 text-gray-800 hover:bg-gray-50 dark:border-white/[0.1] dark:text-gray-200 dark:hover:bg-white/[0.04]"}`}>
                {t.label}{t.id === "pending" && waiting > 0 ? ` (${waiting})` : ""}
              </button>
            ))}
            <form className="ml-auto flex flex-wrap items-center gap-2" onSubmit={(e) => { e.preventDefault(); check.mutate(); }}>
              <input className={`${inputCls} w-44`} placeholder="owner/repository" aria-label="Repository" value={repository} onChange={(e) => setRepository(e.target.value)} />
              <input className={`${inputCls} w-20`} placeholder="PR #" aria-label="Pull request number" inputMode="numeric" value={prNumber} onChange={(e) => setPrNumber(e.target.value.replace(/\D/g, ""))} />
              <button type="submit" disabled={check.isPending || !repository.includes("/") || !prNumber}
                className="rounded-lg border border-gray-300 px-3 py-2 text-xs font-medium text-gray-800 hover:bg-gray-50 disabled:opacity-50 dark:border-white/[0.1] dark:text-gray-200 dark:hover:bg-white/[0.04]">
                {check.isPending ? "Checking…" : "Check a pull request"}
              </button>
            </form>
          </div>
          {check.isError && <p className="mb-3 text-xs text-red-700 dark:text-red-300">{errorText(check.error, "The pull request could not be checked.")}</p>}
          {check.isSuccess && !(check.data as { gated?: boolean }).gated && (
            <p className={`mb-3 text-xs ${muted}`}>{(check.data as { message?: string }).message}</p>
          )}

          {isLoading ? (
            <p className={`text-sm ${muted}`}>Loading…</p>
          ) : changes.length === 0 ? (
            <p className={`${card} p-5 text-sm ${muted}`}>
              {tab === "pending" ? "Nothing is waiting for approval." : "No pull requests here yet."}
            </p>
          ) : (
            <ul className="space-y-3">
              {changes.map((change) => (
                <ChangeRow key={change.id} change={change} open={openId === change.id} onToggle={() => setOpenId(openId === change.id ? null : change.id)} />
              ))}
            </ul>
          )}
        </section>
      </div>
    </PageLayout>
  );
}
